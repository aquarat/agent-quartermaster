#!/usr/bin/env bash
# Install aqmasd on the bastion host.
#
# By default this only PRINTS the steps. With --apply it runs them on the machine it is run on
# (it never connects anywhere else), and every step is idempotent: existing config, keys and
# data are never overwritten. Run it on the bastion as root, from a checkout or a copy of
# deploy/bastion/ plus the aqmasd binary:
#
#   sudo ./install.sh --binary ./aqmasd-linux-arm64 --host bastion            # show the plan
#   sudo ./install.sh --binary ./aqmasd-linux-arm64 --host bastion --apply    # do it
#
# --host NAME refuses to run unless `hostname -s` is NAME (guards against the wrong machine);
# --any-host skips that check.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
binary=""
apply=0
expect_host=""
host_checked=0

while [ $# -gt 0 ]; do
	case "$1" in
	--binary) binary="$2"; shift 2 ;;
	--apply) apply=1; shift ;;
	--host) expect_host="$2"; host_checked=1; shift 2 ;;
	--any-host) expect_host=""; host_checked=1; shift ;;
	-h|--help) sed -n '2,13p' "$0"; exit 0 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

run() {
	if [ "$apply" = 1 ]; then
		echo "+ $*"
		"$@"
	else
		echo "  $*"
	fi
}

if [ "$apply" = 1 ]; then
	[ "$(id -u)" = 0 ] || { echo "--apply needs root" >&2; exit 1; }
	[ "$host_checked" = 1 ] || { echo "--apply needs --host NAME (the bastion's short host name) or --any-host" >&2; exit 1; }
	if [ -n "$expect_host" ] && [ "$(hostname -s)" != "$expect_host" ]; then
		echo "this is $(hostname -s), not $expect_host; refusing (use --any-host to override)" >&2
		exit 1
	fi
	[ -n "$binary" ] && [ -x "$binary" ] || { echo "--binary <path to aqmasd> required" >&2; exit 1; }
else
	echo "Plan (dry run; add --apply to execute on this machine):"
fi

# 1. System user.
if ! id aqmas >/dev/null 2>&1; then
	run useradd --system --user-group --home-dir /var/lib/aqmas --no-create-home --shell /usr/sbin/nologin aqmas
fi

# 2. Binary.
run install -o root -g root -m 0755 "${binary:-./aqmasd-linux-arm64}" /usr/local/bin/aqmasd

# 3. Config (never overwritten).
run install -d -o root -g aqmas -m 0750 /etc/aqmas
if [ ! -e /etc/aqmas/config.toml ]; then
	run install -o root -g aqmas -m 0640 "$here/config.example.toml" /etc/aqmas/config.toml
else
	echo "  (keeping existing /etc/aqmas/config.toml)"
fi
# Who installed aqmas (the account that ran sudo): the default admin account when the owner
# later allows aqmas access to the bastion (Settings → Setup). Only a suggestion: the form can
# change it. Never overwritten.
if [ ! -e /etc/aqmas/installed-by ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] &&
	[[ $SUDO_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && id "$SUDO_USER" >/dev/null 2>&1; then
	run bash -c "umask 027 && printf '%s\n' '$SUDO_USER' > /etc/aqmas/installed-by && chown root:aqmas /etc/aqmas/installed-by"
fi

# 4. systemd unit (data dir /var/lib/aqmas is created by StateDirectory=, mode 0700).
run install -o root -g root -m 0644 "$here/aqmasd.service" /etc/systemd/system/aqmasd.service
run systemctl daemon-reload

cat <<'NEXT'

Next steps (by hand, on the bastion):
  1. Edit /etc/aqmas/config.toml: targets (+ host_key pins), ntfy topic, access.team_domain/aud.
  2. Limit the agent API (TCP 8443) to the LAN. Nothing in this installer does it: with the
     example's listen_agent = ":8443" aqmasd listens on every interface, IPv4 and IPv6, and
     that port takes enrolment requests without a client certificate. Either give it one
     address (listen_agent = "<LAN address>:8443" in config.toml), or install the shipped rule
     set, which drops every other source, all of IPv6 included. Put the LAN's range in
     aqmas-firewall.nft in place of the example range first:
       install -o root -g root -m 0644 aqmas-firewall.nft /etc/aqmas/aqmas-firewall.nft
       install -o root -g root -m 0644 aqmas-firewall.service /etc/systemd/system/
       systemctl daemon-reload && systemctl enable --now aqmas-firewall
     Where firewalld runs and its zone does not admit the port, also open it for the LAN.
     This rule only opens the port; by itself it keeps nobody out:
       firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<LAN CIDR> port port=8443 protocol=tcp accept'
       firewall-cmd --reload
  3. systemctl enable --now aqmasd && journalctl -u aqmasd -n 20
     (first start generates /var/lib/aqmas/ca/*: SSH user CA, client CA, server cert)
  4. sudo -u aqmas aqmasd print-ssh-ca       -> /etc/ssh/aqmas_user_ca.pub on fleet hosts (docs/HOSTS.md)
     sudo -u aqmas aqmasd tls-fingerprint    -> the pin for `aqmas enroll --ca-pin` (sha256:<hex>)
  5. Tunnel: cloudflared-aqmas.yml.example -> /etc/cloudflared/aqmas.yml, the tunnel's credentials
     -> /etc/cloudflared/aqmas.json (both root:root 0600), cloudflared-aqmas.service
     -> /etc/systemd/system/, then systemctl enable --now cloudflared-aqmas. That unit runs
     cloudflared as an unprivileged account; the unit `cloudflared service install` creates
     runs it as root, so do not use that one. Put an Access app (owner only) on the
     public_base_url host name.
  6. sudo -u aqmas aqmasd passkey-enroll-code, open public_base_url within 15 minutes
     and register the owner passkey.
  7. sudo aqmasd maint-init   (after the owner passkey exists): installs the maintenance
     runner so that the organisations cutover, sealing, self-update and upgrades run from
     Settings -> Setup with passkey approvals (docs/SETUP.md).
  8. Cloudflare (optional, milestone 2; docs/CLOUDFLARE.md section 8): put the parent tokens in
     /etc/aqmas/cf-proxy-token and /etc/aqmas/cf-minter-token (root:root 0600), add the
     LoadCredential= drop-in described in aqmasd.service, fill [cloudflare] in config.toml,
     then systemctl daemon-reload && systemctl restart aqmasd.
NEXT

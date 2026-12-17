package config

import "reflect"

// Configuration proposals (decision 261206-150000-01): an agent may propose a new
// configuration file; the owner applies it with a red tap and the root runner writes it. A
// proposal may change only the parts below. Everything else is a trust anchor or decides
// where secrets and approvals go, and stays the owner's own edit on the machine:
//
//   - [seal], [updates], [bastion], [vetting], [access]: written by their own Setup tasks or
//     by the owner, and each changes who is trusted (recipients, release sources, root's
//     sshd, the vetting socket, the web login);
//   - public_base_url, data_dir, listen_agent, listen_web, cli_download_base_url: where the
//     broker keeps its keys and where passkeys, agents and new hosts reach it;
//   - [ntfy]: where notices about every request go;
//   - in [cloudflare]: api_base, allow_insecure_api_base, the token credentials and files,
//     and snapshot_dir: a proposal could otherwise send a file the broker can read to a
//     server of its choosing as a "token".
//
//   - tls_sans (on a sealed store a changed SAN list turns the agent API off until the owner
//     renews its certificate), client_cert_days (how long every new host certificate lives)
//     and owner_name (shown on the page and in passkey ceremonies).
//
// What a proposal may change: [[targets]], [ttl], the rest of [cloudflare] (zones, tunnels,
// guard rails, scopes, rates), [linear] (per-host rates, like Cloudflare's) and agent_api_url.

// ProposalLocked lists the locked parts that differ between old and cur (nil: none). Both
// must be parsed and validated configurations.
func ProposalLocked(old, cur *Config) []string {
	var out []string
	diff := func(name string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			out = append(out, name)
		}
	}
	diff("[seal]", old.Seal, cur.Seal)
	diff("[updates]", old.Updates, cur.Updates)
	diff("[bastion]", old.Bastion, cur.Bastion)
	diff("[vetting]", old.Vetting, cur.Vetting)
	diff("[access]", old.Access, cur.Access)
	diff("[ntfy]", old.Ntfy, cur.Ntfy)
	diff("[apns]", old.APNS, cur.APNS)
	diff("public_base_url", old.PublicBaseURL, cur.PublicBaseURL)
	diff("data_dir", old.DataDir, cur.DataDir)
	diff("listen_agent", old.ListenAgent, cur.ListenAgent)
	diff("listen_web", old.ListenWeb, cur.ListenWeb)
	diff("cli_download_base_url", old.CLIDownloadBaseURL, cur.CLIDownloadBaseURL)
	diff("tls_sans", old.TLSSANs, cur.TLSSANs)
	diff("client_cert_days", old.ClientCertDays, cur.ClientCertDays)
	diff("owner_name", old.OwnerName, cur.OwnerName)
	a, b := old.Cloudflare, cur.Cloudflare
	diff("cloudflare.api_base", a.APIBase, b.APIBase)
	diff("cloudflare.allow_insecure_api_base", a.AllowInsecureAPIBase, b.AllowInsecureAPIBase)
	diff("cloudflare.proxy_token_credential", a.ProxyTokenCredential, b.ProxyTokenCredential)
	diff("cloudflare.proxy_token_file", a.ProxyTokenFile, b.ProxyTokenFile)
	diff("cloudflare.minter_token_credential", a.MinterTokenCredential, b.MinterTokenCredential)
	diff("cloudflare.minter_token_file", a.MinterTokenFile, b.MinterTokenFile)
	diff("cloudflare.snapshot_dir", a.SnapshotDir, b.SnapshotDir)
	// A key this list does not name yet is locked by default: whatever is left after the
	// allowed parts are made equal must match.
	x, y := *old, *cur
	x.live, y.live = nil, nil
	x.Targets, y.Targets = nil, nil
	x.TTL, y.TTL = TTL{}, TTL{}
	x.OwnerName, y.OwnerName = "", ""
	x.ClientCertDays, y.ClientCertDays = 0, 0
	x.TLSSANs, y.TLSSANs = nil, nil
	x.AgentAPIURL, y.AgentAPIURL = "", ""
	x.Cloudflare, y.Cloudflare = Cloudflare{}, Cloudflare{}
	x.Linear, y.Linear = Linear{}, Linear{}
	if len(out) == 0 && !reflect.DeepEqual(x, y) {
		out = append(out, "another setting")
	}
	return out
}

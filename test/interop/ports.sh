# Ports for the interop scripts (sourced by run.sh, run-setup.sh, run-migrate.sh, run-cf.sh;
# vetting.sh and bastion.sh use what their caller sourced). Needs fail() from the caller.
#
# A server the test starts itself binds port 0 and prints the port it got; listening_port reads
# it from its log: release-source.ts, fakellm.ts, fakegh, fakecf, fakeaccess. Only aqmasd and the
# test sshds are given a port in advance, because theirs is written into configuration, enrolled
# clients, setup requests and targets, and must stay the same when they restart: free_ports
# chooses those, and the few that nothing listens on.

USED_PORTS=()

# free_ports VAR...: sets each VAR to a port free on 127.0.0.1, every one different from the
# others and from all handed out before in this script, even ones not bound yet or bound and
# released again. Each is taken from below the kernel's ephemeral range where there is room:
# a port 0 hands out is an ephemeral port, the kind every outgoing connection to 127.0.0.1 (the
# suite makes thousands: curl, ssh, the CLI, the broker) can be given before the server that
# was promised it binds it, which failed a release build once (issue #14).
free_ports() {
	local _fp_out _fp_i
	_fp_out=$(bun -e '
const [n, ...used] = process.argv.slice(1).map(Number);
const skip = new Set(used);
let first = 49152; // macOS and the BSDs: the IANA range
try { first = Number((await Bun.file("/proc/sys/net/ipv4/ip_local_port_range").text()).trim().split(/\s+/)[0]); } catch {}
// Below the ephemeral range when there is room for it; otherwise port 0 (an ephemeral port).
const low = first > 12000 ? Math.max(10000, first - 16384) : 0;
const held = [];
for (let tries = 0; held.length < n && tries < 2000; tries++) {
  const want = low ? low + Math.floor(Math.random() * (first - low)) : 0;
  if (skip.has(want)) continue;
  let s;
  try { s = Bun.listen({ hostname: "127.0.0.1", port: want, socket: { data() {} } }); } catch { continue; }
  if (skip.has(s.port)) { s.stop(true); continue; }
  skip.add(s.port); held.push(s);
}
console.log(held.map((s) => s.port).join(" "));
for (const s of held) s.stop(true);
process.exit(held.length === n ? 0 : 1);
' "$#" ${USED_PORTS[@]+"${USED_PORTS[@]}"}) || fail "no $# free ports on 127.0.0.1"
	read -r -a _fp_out <<<"$_fp_out"
	for ((_fp_i = 1; _fp_i <= $#; _fp_i++)); do
		printf -v "${!_fp_i}" %s "${_fp_out[_fp_i - 1]}"
		USED_PORTS+=("${_fp_out[_fp_i - 1]}")
	done
}

# listening_port LOG TEXT: the port a server bound, from the first line of LOG with TEXT followed
# by [scheme://]127.0.0.1:PORT (e.g. "fakegh: listening on http://127.0.0.1:41234"). Waits up
# to 10 s for it, then fails.
listening_port() {
	local p
	for _ in $(seq 100); do
		p=$(sed -nE "s#.*$2 ([a-z]+://)?127\.0\.0\.1:([0-9]+).*#\2#p" "$1" 2>/dev/null | head -n1)
		[[ -n $p ]] && { echo "$p"; return 0; }
		sleep 0.1
	done
	fail "no port in $1 ($2): $(tail -5 "$1" 2>/dev/null)"
}

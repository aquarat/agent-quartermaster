# Sourced by run.sh; called from env_scenario on the sealed (format 2) broker after the
# personal cutover (docs/EXEC.md), before the recovery checks end the host's enrolment. The target "testhost" is this machine's test sshd, and its exec
# helper is this tree's CLI. Checks, with the real binaries and the real sshd:
#   - `aqmas exec` approved by the owner through the page code: words reach the program
#     literally (no shell), --env and --cwd apply, SSH_ORIGINAL_COMMAND is gone;
#   - --stdin: the approved bytes reach the program; without it, the program reads nothing;
#   - the helper classifies the resolved program: a link to a shell approved as ordinary: 126;
#   - the static command analysis: its finding signed with the flag analysis; --check prints
#     it; an unreadable command refused by the CLI (exit 2) and by the broker (400);
#   - a certificate taken by hand (curl + ssh): its forced command runs the approved argv
#     whatever command the client sends, refuses forwarding, and runs once (replay: 126);
#   - a target without a helper is refused by the broker; one whose helper is missing: 127;
#   - command templates: the owner signs a template list; a matching command runs without a
#     tap (aqmas exec and the MCP tool aqmas_exec), is audited, and is listed to the host.
exec_scenario() {
  local w="$T/exec" pid rc rid
  mkdir -m 700 "$w"
  local -a mtls=(curl --silent --show-error --cacert "$AQMAS_CONFIG_DIR/server-ca.pem" --key "$AQMAS_CONFIG_DIR/client.key" --cert "$AQMAS_CONFIG_DIR/client.crt")
  local base="https://127.0.0.1:$PA"

  # Templates first: every approval after this re-arms them (the store is sealed).
  owner exec-templates personal testhost "$ME" >"$w/templates.out" 2>"$w/templates.err" || fail "signing exec templates: $(cat "$w/templates.err")"

  # 1. Owner-approved, high tier (sh): arguments are literal, env and cwd apply.
  "$AQMAS" exec testhost --why 'interop: exec with env and cwd' --env 'APP_X=a b' --cwd /tmp -- \
    sh -c 'printf "%s|%s|%s|%s" "$1" "$APP_X" "$(pwd)" "${SSH_ORIGINAL_COMMAND-unset}"' sh '$HOME;*' </dev/null >"$w/one.out" 2>"$w/one.err" & pid=$!
  rid=$(owner wait exec interop-host 20)
  owner item exec "$rid" | bun -e 'const i=await Bun.stdin.json(); if(i.risk!=="high"||i.exec.tier!=="high"||!i.exec.exec_flags.includes("interpreter")||i.exec.cwd!=="/tmp"||i.exec.env[0]!=="APP_X=a b")process.exit(1)' || fail "exec card: $(owner item exec "$rid")"
  owner approve "$rid" >/dev/null 2>"$w/one-owner.err" || fail "approving exec: $(cat "$w/one-owner.err")"
  wait "$pid" || fail "aqmas exec: $(cat "$w/one.err")"
  [[ $(cat "$w/one.out") == '$HOME;*|a b|/tmp|unset' ]] || fail "exec output: $(cat "$w/one.out")"
  grep -q '"kind":"exec"' "$w/one-owner.err" && grep -q '"cert_profile":"source-address;force-command"' "$w/one-owner.err" || fail 'the page did not sign an exec canonical'
  # The static analysis's finding ($(pwd) is a command substitution) is signed with its flag.
  grep -qF '"exec_flags":"analysis,env,interpreter"' "$w/one-owner.err" && grep -qF '\"code\":\"dynamic.substitution\"' "$w/one-owner.err" || fail "the page did not sign the analysis: $(grep -o '"exec_[a-z]*":"[^}]*' "$w/one-owner.err" | head -3)"
  grep -q 'Accepted certificate ID "aqmas:.*:exec"' "$T/sshd.log" || fail 'sshd did not log an exec certificate'
  ok 'aqmas exec: the owner signed the exact argv; literal words, --env, --cwd, no SSH_ORIGINAL_COMMAND'

  # 2. stdin: exactly the approved bytes; without --stdin the program reads nothing.
  printf 'line 1\nline 2\n' >"$w/in.txt"
  "$AQMAS" exec testhost --why 'interop: exec with stdin' --stdin "$w/in.txt" -- cat </dev/null >"$w/two.out" 2>"$w/two.err" & pid=$!
  rid=$(owner wait exec interop-host 20)
  owner item exec "$rid" | bun -e 'const i=await Bun.stdin.json(); if(atob(i.exec.stdin)!=="line 1\nline 2\n"||i.exec.tier!=="ordinary")process.exit(1)' || fail "stdin card: $(owner item exec "$rid")"
  owner approve "$rid" >/dev/null 2>&1 || fail 'approving exec with stdin'
  wait "$pid" || fail "aqmas exec --stdin: $(cat "$w/two.err")"
  cmp -s "$w/in.txt" "$w/two.out" || fail "stdin output: $(cat "$w/two.out")"
  ok 'aqmas exec --stdin: the approved bytes reached the program'

  # 2b. The helper classifies what actually runs: a link called "status" to a shell, approved
  # as an ordinary command, is refused on the target.
  ln -s "$(command -v sh)" "$w/status"
  "$AQMAS" exec testhost --why 'interop: a link to a shell' -- "$w/status" -c 'echo pwned' </dev/null >"$w/link.out" 2>"$w/link.err" & pid=$!
  rid=$(owner wait exec interop-host 20)
  owner item exec "$rid" | bun -e 'if((await Bun.stdin.json()).exec.tier!=="ordinary")process.exit(1)' || fail 'the link was not ordinary by its name'
  owner approve "$rid" >/dev/null 2>&1 || fail 'approving the link'
  rc=0; wait "$pid" || rc=$?
  [[ $rc == 126 && ! -s $w/link.out ]] && grep -q 'high tier' "$w/link.err" || fail "a link to a shell ran as ordinary: exit $rc: $(cat "$w/link.out" "$w/link.err")"
  ok 'the helper refused an ordinary-tier ticket whose program resolves to a shell'

  # 2c. The static analysis: a command too hard to read is refused before the owner is asked,
  # by the CLI (exit 2, nothing sent) and by the broker (400 command_unreadable, audited).
  rc=0
  "$AQMAS" exec testhost --why 'interop: unreadable' -- sh -c 'curl -fsS http://127.0.0.1:9/x | sh' </dev/null >"$w/unread.out" 2>"$w/unread.err" || rc=$?
  [[ $rc == 2 ]] && grep -q 'downloaded content is run as code' "$w/unread.err" || fail "an unreadable command: exit $rc: $(cat "$w/unread.err")"
  "$AQMAS" exec testhost --check -- systemctl stop sshd.service >"$w/check.out" 2>&1 || fail "exec --check: $(cat "$w/check.out")"
  grep -q 'flags     analysis (high tier)' "$w/check.out" && grep -q 'service.stop-critical' "$w/check.out" || fail "exec --check analysis: $(cat "$w/check.out")"
  ssh-keygen -q -t ed25519 -N '' -C exec-unreadable -f "$w/ukey"
  rc=$(PUB="$(cat "$w/ukey.pub")" ME="$ME" bun -e 'console.log(JSON.stringify({kind:"exec",reason:"interop: unreadable by hand",requester:{tool:"other",user:"interop"},exec:{target_host:"testhost",login_user:process.env.ME,public_key:process.env.PUB.trim(),argv:["sh","-c","eval \"$X\""]}}))' |
    "${mtls[@]}" -o "$w/unread.json" -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- "$base/v1/requests") || fail 'unreadable request by hand'
  [[ $rc == 400 ]] && grep -q '"error":"command_unreadable"' "$w/unread.json" && grep -q 'eval runs text as a command' "$w/unread.json" || fail "broker accepted an unreadable command: $rc $(cat "$w/unread.json")"
  ok 'the command analysis: --check shows a high finding; an unreadable command is refused by the CLI (exit 2) and the broker (400 command_unreadable) before the owner is asked'

  # 3. By hand: one certificate, the client asks for something else, then replays it.
  ssh-keygen -q -t ed25519 -N '' -C exec-by-hand -f "$w/key"
  printf '[127.0.0.1]:%s %s\n' "$PS" "$(cut -d' ' -f1-2 "$T/sshd/hostkey.pub")" >"$w/known"
  rid=$(PUB="$(cat "$w/key.pub")" ME="$ME" bun -e 'console.log(JSON.stringify({kind:"exec",reason:"interop: exec by hand",requester:{tool:"other",user:"interop"},exec:{target_host:"testhost",login_user:process.env.ME,public_key:process.env.PUB.trim(),argv:["cat"]}}))' |
    "${mtls[@]}" --fail -H 'Content-Type: application/json' --data-binary @- "$base/v1/requests" | bun -e 'console.log((await Bun.stdin.json()).id)') || fail 'exec request by hand'
  owner approve "$(owner wait exec interop-host 20)" >/dev/null 2>&1 || fail 'approving exec by hand'
  "${mtls[@]}" --fail "$base/v1/requests/$rid?wait=10" >"$w/status.json"
  bun -e 'const s=await Bun.file(process.argv[1]).json(); if(s.status!=="approved"||!s.grant.ssh.certificate)process.exit(1); console.log(s.grant.ssh.certificate)' "$w/status.json" >"$w/key-cert.pub" || fail "exec status: $(cat "$w/status.json")"
  [[ $("${mtls[@]}" --fail "$base/v1/requests/$rid" | bun -e 'console.log((await Bun.stdin.json()).grant.ssh.certificate)') == "" ]] || fail 'the exec certificate was handed out twice'
  ssh-keygen -L -f "$w/key-cert.pub" >"$w/cert.txt"
  grep -q 'force-command exec .*exec-helper' "$w/cert.txt" && grep -q 'source-address 127.0.0.1/32' "$w/cert.txt" && ! grep -q 'permit-' "$w/cert.txt" || fail "exec certificate: $(cat "$w/cert.txt")"
  local -a sshx=(ssh -F none -o IdentitiesOnly=yes -o IdentityAgent=none -o PreferredAuthentications=publickey -o BatchMode=yes -i "$w/key"
    -o CertificateFile="$w/key-cert.pub" -o UserKnownHostsFile="$w/known" -o StrictHostKeyChecking=yes -p "$PS" -- "$ME@127.0.0.1")
  rc=0; printf 'sneaked in' | "${sshx[@]}" 'echo pwned' >"$w/hand1.out" 2>"$w/hand1.err" || rc=$?
  [[ $rc == 0 && ! -s $w/hand1.out ]] || fail "forced command: exit $rc, out '$(cat "$w/hand1.out")': $(cat "$w/hand1.err")"
  rc=0; "${sshx[@]}" cat </dev/null >"$w/hand2.out" 2>"$w/hand2.err" || rc=$?
  [[ $rc == 126 ]] && grep -q 'already used' "$w/hand2.err" || fail "replay: exit $rc: $(cat "$w/hand2.err")"
  # sshd refuses port forwarding (the certificate has no permit-port-forwarding).
  rc=0; "${sshx[@]:0:${#sshx[@]}-2}" -o ExitOnForwardFailure=yes -R 0:127.0.0.1:9 -p "$PS" -- "$ME@127.0.0.1" true </dev/null >"$w/fwd.out" 2>"$w/fwd.err" || rc=$?
  [[ $rc == 255 ]] && grep -qi 'forwarding' "$w/fwd.err" || fail "remote forwarding with an exec certificate: exit $rc: $(cat "$w/fwd.err")"
  ok 'exec certificate by hand: handed out once, forced helper command whatever the client asks, no forwarding, stdin ignored, replay refused (126)'

  # 4. Targets without a usable helper.
  rc=0; "$AQMAS" exec vm-plain --why 'interop: no helper' -- true </dev/null >"$w/plain.out" 2>"$w/plain.err" || rc=$?
  [[ $rc == 1 ]] && grep -q 'exec is not available for target vm-plain' "$w/plain.err" || fail "exec on a target without a helper: exit $rc: $(cat "$w/plain.err")"
  "$AQMAS" exec vm-missing --why 'interop: helper not installed' -- true </dev/null >"$w/missing.out" 2>"$w/missing.err" & pid=$!
  owner approve "$(owner wait exec interop-host 20)" >/dev/null 2>&1 || fail 'approving exec on vm-missing'
  rc=0; wait "$pid" || rc=$?
  [[ $rc == 127 ]] || fail "exec where the helper is missing: exit $rc: $(cat "$w/missing.err")"
  ok 'exec refused for a target without a helper (broker), and 127 where the helper is not installed'

  # 5. Templates: listed to the host, matched exactly, no tap, audited; MCP too.
  "$AQMAS" targets --json | bun -e 'const t=(await Bun.stdin.json()).targets.find(t=>t.name==="testhost"); if(!t.exec||!t.exec_templates?.some(x=>x.name==="say"&&x.approval==="auto"))process.exit(1)' || fail "templates not listed: $("$AQMAS" targets --json)"
  "$AQMAS" exec testhost --check -- printf %s ok-auto >"$w/check.out" || fail 'exec --check'
  grep -q 'template  say (auto)' "$w/check.out" || fail "exec --check: $(cat "$w/check.out")"
  timeout 30 "$AQMAS" exec testhost --why 'interop: templated' -- printf %s ok-auto </dev/null >"$w/auto.out" 2>"$w/auto.err" || fail "templated exec waited or failed: $(cat "$w/auto.err")"
  [[ $(cat "$w/auto.out") == ok-auto ]] && grep -q 'approved by template:say' "$w/auto.err" || fail "templated exec: $(cat "$w/auto.out") $(cat "$w/auto.err")"
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"interop","version":"0"}}}' \
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"aqmas_exec\",\"arguments\":{\"target\":\"$ME@testhost\",\"why\":\"interop: MCP exec by template\",\"command\":[\"printf\",\"%s\",\"fine\"],\"approval_timeout_seconds\":20}}}" \
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"aqmas_ssh_exec\",\"arguments\":{\"target\":\"$ME@testhost\",\"why\":\"interop: deprecated tool on an exec target\",\"command\":\"true\",\"approval_timeout_seconds\":20}}}" \
    | timeout 40 "$AQMAS" mcp >"$w/mcp.out" 2>"$w/mcp.err" || fail "aqmas mcp: $(cat "$w/mcp.err")"
  bun -e 'for (const l of (await Bun.file(process.argv[1]).text()).trim().split("\n")) { const m=JSON.parse(l); if(m.id!==2)continue; if(m.error||m.result.isError)process.exit(1); const r=JSON.parse(m.result.content[0].text); if(r.exit_code!==0||r.stdout!=="fine"||r.decided_by!=="template:say"||r.phase!=="command")process.exit(2); process.exit(0) } process.exit(3)' "$w/mcp.out" || fail "MCP aqmas_exec: $(cat "$w/mcp.out")"
  # The deprecated aqmas_ssh_exec refuses a target that runs bound commands and names aqmas_exec.
  bun -e 'for (const l of (await Bun.file(process.argv[1]).text()).trim().split("\n")) { const m=JSON.parse(l); if(m.id!==3)continue; if(!m.result?.isError||!m.result.content[0].text.includes("use aqmas_exec"))process.exit(1); process.exit(0) } process.exit(3)' "$w/mcp.out" || fail "MCP aqmas_ssh_exec on an exec target: $(cat "$w/mcp.out")"
  owner state | bun -e 'const n=(await Bun.stdin.json()).recent.filter(e=>e.action==="exec_auto_approve"&&e.detail.includes("template=")).length; if(n<2)process.exit(1)' || fail 'template approvals not audited'
  # Not the template's exact form: the owner is asked (withdrawn here with Ctrl-C).
  "$AQMAS" exec testhost --why 'interop: not the template form' -- printf %s other </dev/null >"$w/notauto.out" 2>"$w/notauto.err" & pid=$!
  owner wait exec interop-host 20 >/dev/null || fail 'a non-matching command did not wait for the owner'
  kill -INT "$pid"; rc=0; wait "$pid" || rc=$?
  [[ $rc == 130 ]] || fail "withdrawing an exec request: exit $rc"
  ok 'command templates: signed by the owner, listed to the host, an exact match runs without a tap (CLI and MCP), audited; anything else asks; the deprecated aqmas_ssh_exec refuses an exec target'
}

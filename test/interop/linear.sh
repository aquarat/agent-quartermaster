# Sourced by run.sh; called from env_scenario on the sealed (format 2) broker. Linear through
# aqmas (docs/LINEAR.md): the owner's key goes into a Vault item through the page's own code;
# the agent is the real CLI, running curl as the "linear CLI" against the local endpoint with
# the placeholder key; aqmasd classifies each call and forwards it to the fake Linear
# (fakelinear, started by run.sh) with the key, which never reaches the host.
linear_scenario() {
  local w="$T/linear" item=client-a/paas/linear pid rc
  mkdir -m 700 "$w"
  # The child's own curl: POST the GraphQL in $1 to the endpoint with the placeholder key.
  local gql='curl -sS -H "Authorization: $LINEAR_API_KEY" -H "Content-Type: application/json" --data-binary "$1" "$LINEAR_GRAPHQL_ENDPOINT"'

  owner linear-create "$item" "$LIN_KEY_FILE" >"$w/item.json" 2>"$w/create.err" || { cat "$w/create.err"; fail 'creating the Linear item'; }
  bun -e 'const i=await Bun.file(process.argv[1]).json(); if(i.path!==process.argv[2]||i.check.viewer_name!=="Interop Owner"||i.check.workspace!=="Interop Co"||i.check.teams.map(t=>t.key).join()!=="ENG,OPS")process.exit(1)' "$w/item.json" "$item" || fail "created item: $(cat "$w/item.json")"
  "$AQMAS" linear show >"$w/show.out" 2>&1 || fail "aqmas linear show: $(cat "$w/show.out")"
  grep -q 'Interop Owner' "$w/show.out" && grep -q 'ENG (Engineering)' "$w/show.out" && grep -q "$item" "$w/show.out" && grep -Eq '^this host +[0-9]+ of 1000 calls' "$w/show.out" || fail "aqmas linear show: $(cat "$w/show.out")"
  ok 'Linear item: the page sealed the key, the broker checked it with Linear (identity, workspace, teams); aqmas linear show finds the only item and this host'\''s use of its hourly cap'

  # A read at comment level: one approval; the child sees only the endpoint and the placeholder.
  "$AQMAS" linear --access comment --why 'interop: read and answer ENG-1' -- sh -c "$gql"' && printf "\n%s %s\n" "$LINEAR_GRAPHQL_ENDPOINT" "$LINEAR_API_KEY"' sh '{"query":"query Me { viewer { id name } }","operationName":"Me"}' </dev/null >"$w/read.out" 2>"$w/read.err" & pid=$!
  owner linear-decide approve 1800 >/dev/null 2>"$w/approve.err" || { cat "$w/approve.err"; fail 'approving the Linear request'; }
  wait "$pid" || { cat "$w/read.err"; fail 'a read through aqmas linear'; }
  grep -q 'Interop Owner' "$w/read.out" || fail "read answer: $(cat "$w/read.out")"
  grep -q 'Ref ' "$w/read.err" || fail "the CLI did not print a Ref: $(cat "$w/read.err")"
  grep -Eq '^http://127\.0\.0\.1:[0-9]+/graphql aqmas_placeholder_[0-9a-f]{64}$' "$w/read.out" || fail "the child's environment: $(tail -1 "$w/read.out")"
  ok 'aqmas linear: one approval, the command reaches Linear through the local endpoint with a placeholder key'

  # Reusing the grant: a comment works; an issue edit needs write and is refused with the flag.
  timeout 60 "$AQMAS" linear --access comment -- sh -c "$gql" sh '{"query":"mutation { commentCreate(input:{issueId:\"ENG-1\", body:\"on it\"}) { success } }"}' </dev/null >"$w/comment.out" 2>"$w/comment.err" || { cat "$w/comment.err"; fail 'a comment through aqmas linear'; }
  grep -q '"commentCreate"' "$w/comment.out" || fail "comment answer: $(cat "$w/comment.out")"
  timeout 60 "$AQMAS" linear --access comment -- sh -c "$gql" sh '{"query":"mutation { issueUpdate(id:\"ENG-1\", input:{priority:1}) { success } }"}' </dev/null >"$w/update.out" 2>"$w/update.err" || true
  grep -q 'AQMAS_NO_GRANT' "$w/update.out" && grep -q -- '--access write' "$w/update.err" || fail "an update under comment: $(cat "$w/update.out" "$w/update.err")"
  timeout 60 "$AQMAS" linear --access comment -- sh -c "$gql" sh '{"query":"mutation { webhookCreate(input:{url:\"https://example.invalid\", teamId:\"t-eng\"}) { success } }"}' </dev/null >"$w/webhook.out" 2>"$w/webhook.err" || true
  grep -q 'AQMAS_REFUSED' "$w/webhook.out" && grep -q 'webhooks are never proxied' "$w/webhook.out" || fail "a webhook: $(cat "$w/webhook.out")"
  curl -fsS "${AQMASD_LINEAR_TEST_ENDPOINT%/graphql}/__fake/calls" | bun -e 'const c=await Bun.stdin.json(); const ops=c.filter(x=>!x.query.includes("AqmasCheck")); if(!ops.every(x=>x.key_ok)||ops.some(x=>/issueUpdate|webhookCreate/.test(x.query))||!ops.some(x=>x.query.includes("commentCreate")))process.exit(1)' || fail "what reached the fake Linear: $(curl -fsS "${AQMASD_LINEAR_TEST_ENDPOINT%/graphql}/__fake/calls")"
  ok 'the open grant is reused; a comment passes, an issue edit and a webhook are refused before Linear with the reason and the flags'

  # Revoke: the next command asks again; the owner denies; exit 3.
  owner linear-decide revoke >/dev/null 2>"$w/revoke.err" || { cat "$w/revoke.err"; fail 'revoking the Linear grant'; }
  "$AQMAS" linear --why 'interop: after the revoke' -- true </dev/null >/dev/null 2>"$w/again.err" & pid=$!
  owner linear-decide deny >/dev/null 2>"$w/deny.err" || { cat "$w/deny.err"; fail 'denying'; }
  rc=0; wait "$pid" || rc=$?
  [[ $rc == 3 ]] || fail "a denied Linear request exits $rc: $(cat "$w/again.err")"
  ok 'revoking ends the Linear grant; the next command asks the owner again; a denial exits 3'

  # The key never reaches the host, the database in the clear or a log.
  if grep -aFl -e "$(cat "$LIN_KEY_FILE")" "$T/data/aqmas.db" "$T/data/aqmas.db-wal" "$T"/*.log "$w"/* "$T/client/config"/* 2>/dev/null; then fail 'the Linear key leaked'; fi
  ok 'Linear key: sentinel scan of the database, logs and every output is clean'
}

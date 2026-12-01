# Sourced by run.sh; called on the sealed (format 2) broker before env_scenario (whose recovery
# revokes every host; the recovery then also re-wraps this organisation's key). An organisation
# proposed by a host is created, with its scope key, by one "Create and admit" tap (the page's
# own card functions); one Test tap later the host stores values in it (docs/BUCKETS.md §7).
orgscope_scenario() {
  local w="$T/orgscope" pid rc
  mkdir -m 700 "$w"
  printf 'APP_TOKEN=interop-%s\n' "$(openssl rand -hex 8)" >"$w/dev.env"
  "$AQMAS" org create gamma --title Gamma --why "interop: an organisation with its key" </dev/null >"$w/create.out" 2>"$w/create.err" &
  pid=$!
  owner catalogue org-request:gamma:create-keyed || fail "Create and admit with the scope key: $(cat "$w/create.err")"
  wait $pid || fail "aqmas org create: $(cat "$w/create.err")"
  grep -q 'Security → Passkeys → Test' "$w/create.err" || fail "org create did not say the key is untested: $(cat "$w/create.err")"
  "$AQMAS" org ls --json | bun -e 'const o=await Bun.stdin.json(); if(!o.organisations.some(x=>x.slug==="gamma"&&x.scope==="untested"))process.exit(1)' || fail "org ls scope before the test: $("$AQMAS" org ls --json)"
  rc=0
  "$AQMAS" set import gamma/web/dev --from "$w/dev.env" --create --why 'interop: before the test' </dev/null >"$w/untested.out" 2>"$w/untested.err" || rc=$?
  [[ $rc == 1 ]] && grep -q 'has not been tested yet' "$w/untested.err" && grep -q 'run this command again' "$w/untested.err" || fail "import before the test: exit $rc: $(cat "$w/untested.err")"
  owner catalogue org-test:gamma || fail 'the Test tap'
  "$AQMAS" org ls --json | bun -e 'const o=await Bun.stdin.json(); if(!o.organisations.some(x=>x.slug==="gamma"&&x.scope==="ready"))process.exit(1)' || fail 'org ls scope after the test'
  "$AQMAS" set import gamma/web/dev --from "$w/dev.env" --create --why 'interop: after the test' </dev/null >"$w/import.out" 2>"$w/import.err" &
  pid=$!
  owner env-proposal commit gamma/web/dev >/dev/null || fail 'committing into the new organisation'
  wait $pid || fail "import after the test: $(cat "$w/import.err")"
  ok 'org create: one tap creates the organisation, admits the host and makes its key; the host hears scope_untested until the Test tap; then set import --create works'
}

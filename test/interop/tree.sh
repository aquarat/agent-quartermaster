# Sourced by run.sh; called on the sealed broker before env_scenario, whose recovery revokes
# every host (docs/TREE.md, Forgejo #22). The real CLI asks to read a branch of aqmas's own
# data, the owner approves it with a software passkey (shorter, with "don't ask again"), the CLI
# reads under the grant, and a narrowing write batch is applied with one tap; a widening one is
# refused before a card. The write lowers the personal organisation's default, which also ends
# that organisation's live grants.
tree_scenario() {
  local w="$T/tree" pid rc def
  mkdir -m 700 "$w"

  # Nothing is read without a grant, and the CLI says how to ask.
  rc=0; "$AQMAS" tree get catalogue/personal </dev/null >"$w/noget.out" 2>"$w/noget.err" || rc=$?
  [[ $rc != 0 ]] && grep -q 'aqmas tree request catalogue/personal' "$w/noget.err" || fail "tree get without a grant: exit $rc: $(cat "$w/noget.err")"
  rc=0; "$AQMAS" tree request 'catalogue/../audit' --why 'interop: a path trick' </dev/null >/dev/null 2>"$w/trick.err" || rc=$?
  [[ $rc == 2 ]] || fail "a path trick: exit $rc: $(cat "$w/trick.err")"

  # Asked for 30 minutes; the owner grants 15 and "don't ask again" for an hour.
  "$AQMAS" tree request catalogue/personal --ttl 30m --why 'interop: read the personal policy' </dev/null >"$w/req.out" 2>"$w/req.err" & pid=$!
  owner tree read-approve 900 3600 >"$w/read-card.json" 2>"$w/owner-read.err" || fail "approving a read: $(cat "$w/owner-read.err")"
  wait "$pid" || fail "aqmas tree request: $(cat "$w/req.err")"
  grep -q 'read grant' "$w/req.err" && grep -q 'without asking' "$w/req.err" || fail "tree request output: $(cat "$w/req.err")"
  "$AQMAS" tree get catalogue/personal/policy --json </dev/null >"$w/policy.json" 2>"$w/get.err" || fail "tree get under the grant: $(cat "$w/get.err")"
  def=$(bun -e 'const j=await Bun.file(process.argv[1]).json(); const d=j.node.children.default_seconds; if(!d.writable) process.exit(1); console.log(d.value)' "$w/policy.json") || fail "policy read: $(cat "$w/policy.json")"
  rc=0; "$AQMAS" tree get audit </dev/null >/dev/null 2>"$w/audit.err" || rc=$?
  [[ $rc != 0 ]] || fail 'the grant on catalogue/personal covered audit'

  # Below the branch and no longer than the grant: approved by the rule, no card.
  "$AQMAS" tree request catalogue/personal/policy --ttl 10m --why 'interop: read it again' </dev/null >/dev/null 2>"$w/rule.err" || fail "a read under the rule: $(cat "$w/rule.err")"
  grep -q "don't ask again" "$w/rule.err" || fail "not approved by the rule: $(cat "$w/rule.err")"

  # Widening is refused before a card.
  rc=0; "$AQMAS" tree propose "catalogue/personal/policy/default_seconds=$((def + 60))" --why 'interop: widen' </dev/null >/dev/null 2>"$w/widen.err" || rc=$?
  [[ $rc != 0 ]] && grep -q 'only lower it' "$w/widen.err" || fail "a widening write: exit $rc: $(cat "$w/widen.err")"

  # A narrowing batch: refused once (exit 3, the owner's reason shown), then applied.
  "$AQMAS" tree propose "catalogue/personal/policy/default_seconds=$((def - 60))" --why 'interop: shorten the default' </dev/null >/dev/null 2>"$w/deny.err" & pid=$!
  owner tree write-deny >/dev/null 2>"$w/owner-deny.err" || fail "refusing a batch: $(cat "$w/owner-deny.err")"
  rc=0; wait "$pid" || rc=$?
  [[ $rc == 3 ]] && grep -q 'interop: not now' "$w/deny.err" || fail "a refused batch: exit $rc: $(cat "$w/deny.err")"
  "$AQMAS" tree propose "catalogue/personal/policy/default_seconds=$((def - 60))" --why 'interop: shorten the default' </dev/null >/dev/null 2>"$w/apply.err" & pid=$!
  owner tree write-approve >"$w/write-card.json" 2>"$w/owner-apply.err" || fail "applying a batch: $(cat "$w/owner-apply.err")"
  wait "$pid" || fail "aqmas tree propose: $(cat "$w/apply.err")"
  grep -q 'applied' "$w/apply.err" || fail "tree propose output: $(cat "$w/apply.err")"
  "$AQMAS" tree show --json </dev/null >"$w/show.json" || fail 'aqmas tree show'
  ok 'tree: a read grant the owner shortened, a "don'"'"'t ask again" read, a widening write refused, a narrowing batch refused and then applied with one tap'
}

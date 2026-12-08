# Sourced by run.sh; called from env_scenario on the sealed (format 2) broker, inside its
# disposable RAM XDG_RUNTIME_DIR. 0.19.0 (decision 261208-130000-01, issue #9): a host
# stores certificate and key files with `aqmas set put --from-file`, the owner commits each
# with a software passkey through the page's own card, and run, checkout, checkout-shell and
# get deliver them as files, byte for byte, one pair at a time (--only), removed afterwards.
files_scenario() {
  local w="$T/files" path=client-a/tls/certs pid rc k f fs
  mkdir -m 700 "$w" "$w/co"
  fs="interop-file-$(openssl rand -hex 16)"
  printf -- '-----BEGIN CERTIFICATE-----\n%s-cert-a\n-----END CERTIFICATE-----\n' "$fs" >"$w/a.crt"
  { head -c 40000 /dev/urandom; printf '%s-key-a' "$fs"; head -c 20000 /dev/urandom; } >"$w/a.key"
  printf -- '-----BEGIN CERTIFICATE-----\n%s-cert-b\n-----END CERTIFICATE-----\n' "$fs" >"$w/b.crt"
  { head -c 3000 /dev/urandom; printf '%s-key-b' "$fs"; } >"$w/b.key"
  chmod 600 "$w"/*.crt "$w"/*.key

  # Four proposals, the first creating the set; each card names the file.
  local create=(--create --title 'TLS certificates')
  for k in SITE_A_CERT:a.crt SITE_A_KEY:a.key SITE_B_CERT:b.crt SITE_B_KEY:b.key; do
    "$AQMAS" set put "$path" "${k%%:*}" --from-file "$w/${k#*:}" --why "interop: store ${k#*:}" "${create[@]}" >"$w/put.out" 2>"$w/put.err" & pid=$!
    owner env-proposal commit "$path" >"$w/card.json"; wait "$pid" || fail "set put --from-file ${k#*:}: $(cat "$w/put.err")"
    ! grep -q 'checkout --file' "$w/put.err" || fail "set put --from-file talked about checkout files: $(cat "$w/put.err")"
    bun -e 'const p=await Bun.file(process.argv[1]).json(); if(JSON.stringify(p.files)!==JSON.stringify([process.argv[2]]))process.exit(1)' "$w/card.json" "${k%%:*}" || fail "proposal card files: $(cat "$w/card.json")"
    create=()
  done
  [[ $("${mtls[@]}" --fail "$base/v2/env/set?path=$path" | bun -e 'console.log((await Bun.stdin.json()).files.join())') == SITE_A_CERT,SITE_A_KEY,SITE_B_CERT,SITE_B_KEY ]] || fail 'the set does not list its files'

  # Without --files: refused here, before anything is asked (exit 2).
  rc=0; "$AQMAS" run "$path" --why 'interop: no --files' -- true </dev/null >"$w/nofiles.out" 2>"$w/nofiles.err" || rc=$?
  [[ $rc == 2 ]] && grep -q -- '--files' "$w/nofiles.err" || fail "run without --files: exit $rc: $(cat "$w/nofiles.err")"

  # run: one pair, byte for byte, under the RAM directory, gone afterwards; the other pair
  # is not released.
  "$AQMAS" run "$path" --only SITE_A_CERT,SITE_A_KEY --files --why 'interop: deploy site a' -- \
    sh -c 'cmp -s "$SITE_A_CERT" "$1" && cmp -s "$SITE_A_KEY" "$2" && test -z "${SITE_B_CERT-}${SITE_B_KEY-}" && case $SITE_A_KEY in "$XDG_RUNTIME_DIR"/*) ;; *) exit 9;; esac && test "$(stat -c %a "$SITE_A_KEY")" = 600 && printf %s "$SITE_A_KEY" >"$3"' \
    sh "$w/a.crt" "$w/a.key" "$w/run-path" </dev/null >"$w/run.out" 2>"$w/run.err" & pid=$!
  owner env-decide approve process; wait "$pid" || fail "run --files --only: $(cat "$w/run.err")"
  [[ -s $w/run-path && ! -e $(cat "$w/run-path") ]] || fail 'run left its file behind'
  # The command's exit status is aqmas's.
  rc=0; "$AQMAS" run "$path" --only SITE_B_KEY --files --why 'interop: exit status' -- sh -c 'exit 7' </dev/null >/dev/null 2>"$w/exit.err" & pid=$!
  owner env-decide approve process; wait "$pid" || rc=$?
  [[ $rc == 7 ]] || fail "run --files exit status: $rc"

  # checkout: the .env holds the paths; check-in removes them.
  (cd "$w/co"; "$AQMAS" co "$path" --only SITE_B_CERT,SITE_B_KEY --files --why 'interop: check out site b') >"$w/co.out" 2>"$w/co.err" & pid=$!
  owner env-decide approve file; wait "$pid" || fail "checkout --files: $(cat "$w/co.err")"
  f=$(sed -n 's/^SITE_B_KEY=//p' "$w/co/.env")
  cmp -s "$f" "$w/b.key" && cmp -s "$(sed -n 's/^SITE_B_CERT=//p' "$w/co/.env")" "$w/b.crt" || fail 'checkout --files: contents'
  ! grep -q SITE_A "$w/co/.env" || fail 'checkout released the other pair'
  "$AQMAS" ci "$path"; [[ ! -e $f && ! -L $w/co/.env ]] || fail 'checkin left the files'

  # checkout-shell: the exports hold the paths; checkin-shell removes them.
  (eval "$("$AQMAS" cos "$path" --only SITE_A_KEY --files --why 'interop: shell')"; cmp -s "$SITE_A_KEY" "$w/a.key" || exit 1; printf %s "$SITE_A_KEY" >"$w/shell-path"; eval "$("$AQMAS" cis "$path")"; [[ ! -v SITE_A_KEY ]]) >"$w/shell.out" 2>"$w/shell.err" & pid=$!
  owner env-decide approve shell; wait "$pid" || fail "checkout-shell --files: $(cat "$w/shell.err")"
  [[ -s $w/shell-path && ! -e $(cat "$w/shell-path") ]] || fail 'checkin-shell left the file'

  # get: one key, its bytes exactly (agentiface.sh turned get off for client-a).
  owner catalogue policy:client-a:get=on || fail 'turning aqmas get on'
  "$AQMAS" get "$path" --only SITE_A_KEY --why 'interop: get a key file' >"$w/got.key" 2>"$w/get.err" </dev/null & pid=$!
  owner env-decide approve get; wait "$pid" || fail "get --only: $(cat "$w/get.err")"
  cmp -s "$w/got.key" "$w/a.key" || fail 'get of a file is not byte for byte'
  rm "$w/got.key"

  [[ -z $(ls -A "$XDG_RUNTIME_DIR/aqmas-env") ]] || fail "files left in the RAM directory: $(ls -A "$XDG_RUNTIME_DIR/aqmas-env")"
  # No database page, log or output holds the files.
  if grep -aFl "$fs" "$T/data/aqmas.db" "$T/data/aqmas.db-wal" "$w"/*.out "$w"/*.err "$w/card.json" "$T"/seal-*.log 2>/dev/null; then fail 'a stored file leaked'; fi
  ok 'files: set put --from-file x4 (cards name the files); refused without --files; run/checkout/checkout-shell/get --only --files byte for byte, private, removed; exit status; sentinel scan'
}

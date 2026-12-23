# Sourced by run.sh; called from env_scenario on the sealed (format 2) broker. GitHub through
# the aqmas proxy (docs/GITHUB.md): the owner's tokens go into a Vault item through the page's
# own code; the agent is the real CLI; git, curl and (where installed) gh run unchanged on the
# host through `aqmas gh`'s local proxy; aqmasd forwards to the fake GitHub (fakegh, started by
# run.sh) with the token, which never reaches the host.
github_scenario() {
  local w="$T/github" item=client-a/paas/github pid
  mkdir -m 700 "$w"
  local -a git=(git -c user.name=interop -c user.email=interop@example.invalid -c init.defaultBranch=main)

  owner github-create "$item" "$GH_MAIN_FILE" "$GH_WF_FILE" >"$w/item.json" 2>"$w/create.err" || { cat "$w/create.err"; fail 'creating the GitHub item'; }
  bun -e 'const i=await Bun.file(process.argv[1]).json(); if(i.path!==process.argv[2]||i.check.login!=="octo-owner"||i.check.user_id!==583231||!i.check.workflow.digest||i.check.main.scopes.includes("workflow"))process.exit(1)' "$w/item.json" "$item" || fail "created item: $(cat "$w/item.json")"
  "$AQMAS" gh --show >"$w/show.out" 2>&1 || fail "aqmas gh --show: $(cat "$w/show.out")"
  grep -q 'octo-owner' "$w/show.out" && grep -q "$item" "$w/show.out" || fail "aqmas gh --show: $(cat "$w/show.out")"
  ok 'GitHub item: the page sealed the tokens, the broker checked them with GitHub; aqmas gh finds the only item'

  # Clone with write access: one approval, the owner narrows nothing; the remote stays github.com.
  "$AQMAS" gh --repo acme/web --access write --why 'interop: work on acme/web' -- "${git[@]}" clone -q https://github.com/acme/web.git "$w/web" </dev/null >"$w/clone.out" 2>"$w/clone.err" & pid=$!
  owner github-decide approve 1800 >/dev/null 2>"$w/approve.err" || { cat "$w/approve.err"; fail 'approving the GitHub request'; }
  wait "$pid" || { cat "$w/clone.err"; fail 'git clone through aqmas gh'; }
  grep -q 'Ref ' "$w/clone.err" || fail "the CLI did not print a Ref: $(cat "$w/clone.err")"
  [[ -f $w/web/README.md && $(git -C "$w/web" remote get-url origin) == https://github.com/acme/web.git ]] || fail 'the clone is not github.com/acme/web'

  # Inside the clone: no --repo (from the remote), no --why (the open grant).
  (cd "$w/web" && echo change >>README.md && "${git[@]}" commit -qam 'interop change' && timeout 60 "$AQMAS" gh --access write -- "${git[@]}" push -q origin HEAD:refs/heads/fix-42 </dev/null >"$w/push.out" 2>"$w/push.err") || { cat "$w/push.err"; fail 'git push through aqmas gh (reusing the grant)'; }
  git --git-dir="$GH_GIT/acme/web.git" log --oneline fix-42 | grep -q 'interop change' || fail 'the push did not reach the fake GitHub'
  grep -q 'acme/web' "$w/push.err" || fail "the CLI did not say which remote it used: $(cat "$w/push.err")"
  ok 'git clone and push over HTTPS through aqmas gh: one approval, then the grant is reused; the remote is plain github.com'

  # A workflow file needs the workflows capability: GitHub refuses the main token's push.
  (cd "$w/web" && mkdir -p .github/workflows && echo 'on: push' >.github/workflows/ci.yml && "${git[@]}" add .github && "${git[@]}" commit -qm 'add a workflow' && ! timeout 60 "$AQMAS" gh --access write -- "${git[@]}" push -q origin HEAD:refs/heads/wf </dev/null >"$w/wf.out" 2>"$w/wf.err") || fail 'a workflow file was pushed under a plain write grant'
  grep -qi 'workflow' "$w/wf.err" || fail "the workflow refusal: $(cat "$w/wf.err")"
  ok 'a push that adds a workflow file is refused by GitHub under a write grant (main token without the workflow scope)'

  # The API with curl (and gh where installed), unchanged URLs.
  timeout 60 "$AQMAS" gh --repo acme/web --access write -- curl -fsS https://api.github.com/repos/acme/web </dev/null >"$w/curl.out" 2>"$w/curl.err" || { cat "$w/curl.err"; fail 'curl through aqmas gh'; }
  grep -q '"acme/web"\|"full_name"' "$w/curl.out" || fail "curl answer: $(cat "$w/curl.out")"
  # An encoded slash (%2F) in a file path, as gh writes it: the same file as with "/", and a
  # workflow file still needs the workflows capability.
  timeout 60 "$AQMAS" gh --repo acme/web --access write -- curl -fsS -X PUT -H 'Content-Type: application/json' --data '{"message":"m","content":"aW50ZXJvcA=="}' \
    'https://api.github.com/repos/acme/web/contents/docs%2Fnote.md' </dev/null >"$w/slash-put.out" 2>"$w/slash-put.err" || { cat "$w/slash-put.err"; fail 'a contents path with %2F through aqmas gh'; }
  timeout 60 "$AQMAS" gh --repo acme/web --access write -- curl -fsS https://api.github.com/repos/acme/web/contents/docs/note.md </dev/null >"$w/slash-get.out" 2>"$w/slash-get.err" || { cat "$w/slash-get.err"; fail 'the file written with %2F was not found under its plain path'; }
  grep -q 'aW50ZXJvcA==' "$w/slash-get.out" || fail "the file written with %2F: $(cat "$w/slash-get.out")"
  if timeout 60 "$AQMAS" gh --repo acme/web --access write -- curl -fsS -X PUT -H 'Content-Type: application/json' --data '{"message":"m","content":"b246IHB1c2g="}' \
    'https://api.github.com/repos/acme/web/contents/.github%2Fworkflows%2Fslash.yml' </dev/null >/dev/null 2>"$w/slash-wf.err"; then fail 'a workflow file was written through %2F under a plain write grant'; fi
  grep -q -- '--cap workflows' "$w/slash-wf.err" || fail "the %2F workflow refusal does not name the capability: $(cat "$w/slash-wf.err")"
  if command -v gh >/dev/null; then
    local -a ghx=(timeout 60 "$AQMAS" gh --repo acme/web --access write --)
    "${ghx[@]}" gh api repos/acme/web </dev/null >"$w/gh.out" 2>"$w/gh.err" || { cat "$w/gh.err"; fail 'gh api through aqmas gh'; }
    grep -q 'full_name' "$w/gh.out" || fail "gh api answer: $(cat "$w/gh.out")"
    # gh's own flows: GraphQL with label, milestone and ref node IDs that must resolve to acme/web.
    "${ghx[@]}" gh issue create -R acme/web --title t --body b --label bug </dev/null >"$w/gh-issue.out" 2>"$w/gh-issue.err" || { cat "$w/gh-issue.err"; fail 'gh issue create --label through aqmas gh'; }
    "${ghx[@]}" gh pr create -R acme/web --head fix-42 --base main --title t --body b --milestone v1 </dev/null >"$w/gh-pr.out" 2>"$w/gh-pr.err" || { cat "$w/gh-pr.err"; fail 'gh pr create --milestone through aqmas gh'; }
    "${ghx[@]}" gh api graphql -f query='mutation($id:ID!){deleteRef(input:{refId:$id}){clientMutationId}}' -f id=REF_fix42 </dev/null >"$w/gh-delref.out" 2>"$w/gh-delref.err" || { cat "$w/gh-delref.err"; fail 'deleteRef through aqmas gh'; }
    curl -fsS "$AQMASD_GITHUB_TEST_BASE/__fake/model?repo=acme/web" | bun -e 'const m=await Bun.stdin.json(); const i=m.issues.find(x=>x.title==="t"), p=m.pulls.find(x=>x.title==="t");
      if(!i||JSON.stringify(i.labelIds)!==JSON.stringify(["LA_bug"])||!p||p.headRefName!=="fix-42"||p.milestoneId!=="MI_v1"||!m.deleted_refs.includes("REF_fix42"))process.exit(1)' || fail "gh flows did not reach the fake as expected: $(curl -fsS "$AQMASD_GITHUB_TEST_BASE/__fake/model?repo=acme/web")"
    # A node of another repository is not attributed to acme/web: refused before GitHub.
    if "${ghx[@]}" gh api graphql -f query='mutation($id:ID!){deleteRef(input:{refId:$id}){clientMutationId}}' -f id=R_102 </dev/null >/dev/null 2>"$w/gh-foreign.err"; then fail 'a mutation on another repository was forwarded'; fi
  fi

  # Attachments: a file for an issue, a pull request or a comment goes to
  # uploads.github.com/user-attachments/assets, which names its repository only by repository_id
  # (acme/web is 101, acme/docs 102). Write on the resolved repository covers it.
  local -a ghw=(timeout 60 "$AQMAS" gh --repo acme/web --access write --)
  local att='https://uploads.github.com/user-attachments/assets'
  printf '\211PNG\r\n\032\n interop screenshot' >"$w/shot.png"
  printf '\032\105\337\243 interop recording' >"$w/demo.webm"
  "${ghw[@]}" curl -fsS -X POST -H 'Content-Type: application/octet-stream' -H 'Accept: application/vnd.github+json' --data-binary @"$w/shot.png" \
    "$att?name=curl-shot.png&content_type=image%2Fpng&repository_id=101" </dev/null >"$w/att.out" 2>"$w/att.err" || { cat "$w/att.err"; fail 'an attachment upload through aqmas gh'; }
  grep -q 'https://github.com/user-attachments/assets/' "$w/att.out" || fail "attachment answer: $(cat "$w/att.out")"
  curl -fsS "$AQMASD_GITHUB_TEST_BASE/__fake/model?repo=acme/web" | bun -e 'const m=await Bun.stdin.json(); const a=m.attachments.find(x=>x.name==="curl-shot.png");
    const sum=new Bun.CryptoHasher("sha256").update(await Bun.file(process.argv[1]).arrayBuffer()).digest("hex");
    if(!a||a.repository!=="acme/web"||a.content_type!=="image/png"||a.sha256!==sum)process.exit(1)' "$w/shot.png" || fail 'the attachment did not reach the fake GitHub as sent'
  # Another repository's ID, no ID, and a read grant's level: refused by aqmas with the flags that would allow it.
  if "${ghw[@]}" curl -fsS -X POST -H 'Content-Type: application/octet-stream' --data-binary @"$w/shot.png" "$att?name=x.png&content_type=image%2Fpng&repository_id=102" </dev/null >/dev/null 2>"$w/att-docs.err"; then fail 'an attachment was uploaded to a repository outside the grant'; fi
  grep -q -- '--repo acme/docs' "$w/att-docs.err" || fail "the attachment refusal does not name the flags: $(cat "$w/att-docs.err")"
  if "${ghw[@]}" curl -fsS -X POST -H 'Content-Type: application/octet-stream' --data-binary @"$w/shot.png" "$att?name=x.png&content_type=image%2Fpng" </dev/null >/dev/null 2>"$w/att-noid.err"; then fail 'an attachment without repository_id was forwarded'; fi
  grep -q 'repository_id' "$w/att-noid.err" || fail "the refusal of an attachment without repository_id: $(cat "$w/att-noid.err")"
  # A form body could name a repository too (curl's default type for --data): the body must be the file.
  if "${ghw[@]}" curl -fsS -X POST --data 'repository_id=102' "$att?name=x.png&content_type=image%2Fpng&repository_id=101" </dev/null >/dev/null 2>"$w/att-form.err"; then fail 'an attachment sent as a form was forwarded'; fi
  grep -q 'application/octet-stream' "$w/att-form.err" || fail "the refusal of an attachment sent as a form: $(cat "$w/att-form.err")"
  curl -fsS "$AQMASD_GITHUB_TEST_BASE/__fake/model?repo=acme/web" | bun -e 'const m=await Bun.stdin.json(); if(m.attachments.some(x=>x.name==="x.png"))process.exit(1)' || fail 'a refused attachment reached the fake GitHub'
  if command -v gh >/dev/null; then
    # gh's own --attach flows: it reads the repository's ID and the viewer's permission, uploads
    # each file, and writes the returned URLs into the body.
    (cd "$w/web" && "${git[@]}" push -q "$GH_GIT/acme/web.git" HEAD~1:refs/heads/attach-28) || fail 'seeding the attach-28 branch'
    printf 'Before:\n\n![shot](./shot.png)\n' >"$w/body.md"
    (cd "$w" && "${ghw[@]}" gh pr create -R acme/web --head attach-28 --base main --title attached --body-file body.md --attach ./shot.png --attach ./demo.webm </dev/null >"$w/gh-att-pr.out" 2>"$w/gh-att-pr.err") || { cat "$w/gh-att-pr.err"; fail 'gh pr create --attach through aqmas gh'; }
    local prn; prn=$(grep -o '/pull/[0-9]*' "$w/gh-att-pr.out" | tail -1 | cut -d/ -f3)
    [[ -n $prn ]] || fail "gh pr create --attach printed no pull request: $(cat "$w/gh-att-pr.out" "$w/gh-att-pr.err")"
    (cd "$w" && "${ghw[@]}" gh pr edit "$prn" -R acme/web --body-file body.md --attach ./shot.png </dev/null >"$w/gh-att-edit.out" 2>"$w/gh-att-edit.err") || { cat "$w/gh-att-edit.err"; fail 'gh pr edit --body-file --attach through aqmas gh'; }
    (cd "$w" && "${ghw[@]}" gh pr comment "$prn" -R acme/web --body 'recording attached' --attach ./demo.webm </dev/null >"$w/gh-att-prc.out" 2>"$w/gh-att-prc.err") || { cat "$w/gh-att-prc.err"; fail 'gh pr comment --attach through aqmas gh'; }
    (cd "$w" && "${ghw[@]}" gh issue create -R acme/web --title attached-issue --body-file body.md --attach ./shot.png </dev/null >"$w/gh-att-issue.out" 2>"$w/gh-att-issue.err") || { cat "$w/gh-att-issue.err"; fail 'gh issue create --attach through aqmas gh'; }
    local isn; isn=$(grep -o '/issues/[0-9]*' "$w/gh-att-issue.out" | tail -1 | cut -d/ -f3)
    [[ -n $isn ]] || fail "gh issue create --attach printed no issue: $(cat "$w/gh-att-issue.out" "$w/gh-att-issue.err")"
    (cd "$w" && "${ghw[@]}" gh issue edit "$isn" -R acme/web --body-file body.md --attach ./shot.png </dev/null >"$w/gh-att-ie.out" 2>"$w/gh-att-ie.err") || { cat "$w/gh-att-ie.err"; fail 'gh issue edit --attach through aqmas gh'; }
    (cd "$w" && "${ghw[@]}" gh issue comment "$isn" -R acme/web --body 'recording attached' --attach ./demo.webm </dev/null >"$w/gh-att-ic.out" 2>"$w/gh-att-ic.err") || { cat "$w/gh-att-ic.err"; fail 'gh issue comment --attach through aqmas gh'; }
    curl -fsS "$AQMASD_GITHUB_TEST_BASE/__fake/model?repo=acme/web" | bun -e 'const m=await Bun.stdin.json();
      const n=(name,type)=>m.attachments.filter(x=>x.name===name&&x.content_type===type&&x.repository==="acme/web").length;
      const p=m.pulls.find(x=>x.title==="attached"), i=m.issues.find(x=>x.title==="attached-issue");
      const linked=b=>typeof b==="string"&&b.includes("https://github.com/user-attachments/assets/")&&!b.includes("./shot.png");
      if(n("shot.png","image/png")!==4||n("demo.webm","video/webm")!==3||!p||!linked(p.body)||!i||!linked(i.body)||m.comments.filter(c=>linked(c.body)).length!==2)process.exit(1)' \
      || fail "gh --attach did not reach the fake as expected: $(curl -fsS "$AQMASD_GITHUB_TEST_BASE/__fake/model?repo=acme/web")"
    ok 'gh --attach: pr create, pr edit, pr comment, issue create, issue edit and issue comment upload their files and write the returned URLs'
  fi
  ok 'attachments: an upload names its repository by ID and needs write on it; another repository, no ID or a form body: refused, with the flags that would allow it where a grant would'

  # Outside the grant: refused by aqmas, and the CLI says which grant would allow it.
  if timeout 60 "$AQMAS" gh --repo acme/web --access write -- curl -fsS https://api.github.com/repos/acme/docs </dev/null >/dev/null 2>"$w/docs.err"; then fail 'a repository outside the grant was reachable'; fi
  grep -q -- '--repo acme/docs' "$w/docs.err" || fail "the refusal does not name the flags: $(cat "$w/docs.err")"
  ok 'curl and gh reach the API through the proxy (gh api, gh issue create --label, gh pr create --milestone, deleteRef); a call outside the grant is refused with the flags that would allow it'

  # Revoke: the next command asks again; the owner denies; exit 3.
  owner github-decide revoke >/dev/null 2>"$w/revoke.err" || { cat "$w/revoke.err"; fail 'revoking the GitHub grant'; }
  "$AQMAS" gh --repo acme/web --access write --why 'interop: after the revoke' -- true </dev/null >/dev/null 2>"$w/again.err" & pid=$!
  owner github-decide deny >/dev/null 2>"$w/deny.err" || { cat "$w/deny.err"; fail 'denying'; }
  local rc=0; wait "$pid" || rc=$?
  [[ $rc == 3 ]] || fail "a denied GitHub request exits $rc: $(cat "$w/again.err")"
  ok 'revoking ends the grant; the next command asks the owner again; a denial exits 3'

  # The token never reaches the host, the database in the clear or a log.
  if grep -aFl -e "$(cat "$GH_MAIN_FILE")" -e "$(cat "$GH_WF_FILE")" "$T/data/aqmas.db" "$T/data/aqmas.db-wal" "$T"/*.log "$w"/* "$T/client/config"/* 2>/dev/null; then fail 'a GitHub token leaked'; fi
  ok 'GitHub tokens: sentinel scan of the database, logs and every output is clean'
}

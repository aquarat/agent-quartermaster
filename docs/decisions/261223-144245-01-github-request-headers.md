# GitHub: `Time-Zone` and `GraphQL-Features: merge_queue` are passed on; a dropped header is reported

- Date: 2026-12-23
- Decided by: the owner asked for the gaps an audit of gh 2.103.3 found in the GitHub proxy to
  be closed; a contributor (AI agent) for which headers are passed on, the value checks, the
  warning, the method-override refusal on the host and what stays dropped
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.1, §3.2; `docs/API.md` ("GitHub proxy"); `docs/AGENTS.md` (GitHub)

**Problem.** The local proxy and aqmasd each pass on ten request headers and drop the rest.
The audit found gh sending four more that were dropped, and `gh api -H NAME:VALUE` loses
any other header without a word:

| Header | Who sets it | What it is |
|---|---|---|
| `GraphQL-Features: merge_queue` | gh, on every API call (`api/client.go`) | opts a GraphQL call in to the merge-queue fields |
| `Time-Zone: <zone>` | go-gh, on every call: the machine's zone | the zone GitHub stamps a write in when the call gives no time (REST documentation, "Timezones and the REST API") |
| `X-GH-Cache-TTL: 30s` | gh's cached client | read by go-gh's own cache transport; it stays on the wire but is not GitHub's |
| `Cache-Control`, `Pragma: no-cache` | seen in the audit; which part of gh or git sent them was not traced | cache hints |

Everything else gh sets is on the list already (`Accept`, `Content-Type`, `User-Agent`,
`X-GitHub-Api-Version`) or is replaced by aqmasd (`Authorization`).

**What.**

- **`GraphQL-Features`** is passed on with `POST api.github.com/graphql` only, cut down to
  the feature names in `api.GHGraphQLFeatures`: today `merge_queue`. Names are matched
  exactly; an unlisted name is cut out and the listed ones go on (`merge_queue, sub_issues`
  becomes `merge_queue`); a header with no listed name is dropped.
- **`Time-Zone`** is passed on with calls to `api.github.com`, when it is exactly one value
  shaped like an IANA zone name (parts of letters, digits, `_`, `+`, `-` starting with a
  letter, joined by `/`, at most 64 bytes); otherwise it is dropped.
- The list and the checks are one function, `api.GHForwardHeader`, used by the local proxy
  and by aqmasd: a host can call `/gh/` without the local proxy, so aqmasd cannot rely on it.
- **A dropped header is reported.** The local proxy prints one line on stderr, once per run
  and header, for a request header it does not pass on (`gh: the request header X-Custom is
  not sent to GitHub; aqmas passes on only ...`), for an unlisted `GraphQL-Features` name and
  for a `Time-Zone` that is not a zone name. Not reported: `Authorization`, `Cookie`,
  `Proxy-*`, the connection's own headers (`Host`, `Content-Length`, `Connection`, `Expect`,
  ...), `Pragma`, `Cache-Control`, `Accept-Language`, `Sec-*` and `X-GH-Cache-TTL|DIR`: tools
  send those by themselves and nobody waits for their effect. The cost is one pass over the
  request's headers per call.
- **A method override is refused on the host too.** aqmasd refuses a call that carries
  `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override`, but the local proxy
  dropped them before aqmasd saw them, so the call went out with the method it was sent with
  (safe for attribution, but not what the caller meant). The local proxy now answers 400
  `bad_request` itself.

**Why `merge_queue` is safe to pass on.** The catalogue decides a GraphQL call on its
document, parsed against GitHub's public schema, and refuses any field, argument or mutation
that schema does not have. A feature name can only matter to the decision if it makes GitHub
read a document the catalogue accepted differently from what the public schema says. With
`merge_queue` the with-header behaviour is the one every gh call to GitHub already has, and
the merge-queue fields and mutations it names (`mergeQueue`, `mergeQueueEntry`,
`isInMergeQueue`, `enqueuePullRequest`, `dequeuePullRequest`) are in the public schema the
catalogue reads. No other name is passed on, because that argument has to be made per name:
a feature may add input fields to a mutation or change what an existing field returns, and
GitHub announces such names one by one. A name is added to `api.GHGraphQLFeatures` when
something needs it and what it switches on has been read against the catalogue.

Whether GitHub still needs the header for the merge-queue fields was not tested (no call was
made with the owner's token for this work): gh sends it, so the proxy now sends what gh sends.

**Why `Time-Zone` is safe to pass on.** It changes the zone of a timestamp GitHub generates
for a write that carries none (a commit made through the contents API). It names no resource
and no actor. The value check keeps the header to a name.

**Kept dropped.**

- `Authorization`, `Cookie`, `X-GitHub-OTP`, anything `Proxy-*`: credentials are aqmasd's.
- `Host`, `Forwarded`, `X-Forwarded-*`: they could tell GitHub or something in front of it
  about another host or client.
- `X-GitHub-Next-Global-ID` (the format of node IDs in answers): harmless as far as was
  read, but nothing gh sends needs it; the warning says it was dropped.
- `X-GH-Cache-TTL`, `Cache-Control`, `Pragma`: not GitHub's API's to read.
- Every header nobody listed. `gh api -H` with such a header now prints the warning instead
  of failing: the call may be fine without it, and refusing would break tools that add
  harmless headers of their own.

**Tests.** `internal/api` (`TestGHForwardHeader`: the list, the two value checks, routes,
what is dropped), the broker (`TestGitHubForwardedHeaders`: the headers GitHub receives for a
call with gh's headers and a caller's extras, name by name and nothing else; the features
filter; the zone check; method overrides), the local proxy (`TestGitHubProxyHeaders`: what
aqmasd receives, each warning once, the quiet headers, the method-override refusal).

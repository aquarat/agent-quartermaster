# Release checksums from the public download address, not the GitHub API

- Date: 2026-12-01
- Decided by: an AI agent, after the owner's bastion upgrade was blocked by "GitHub: release
  API: HTTP 403" and the owner asked for aqmas to set up a token for its update checks
- Status: built (0.14.1)

1. **What happened.** Without a token every checksum file cost two GitHub REST API calls (the
   release by tag, then the attachment). The broker checks every five minutes; while a release
   was published but not yet installed that was four calls a check, about 48 an hour, of the 60
   GitHub allows per address without a token, shared by every machine behind the home router.
   Anything else on the network then used up the rest and the check failed with 403.
2. **Not a minted token.** The owner asked whether the stored GitHub token could mint one for the
   checks. It cannot: aqmas holds a classic personal access token, and GitHub has no API that
   creates personal access tokens (classic or fine-grained) from another token. Using the stored
   token itself was ruled out too: it is sealed in its bucket and opened only for an approved
   call, and an owner token with every scope is the wrong credential for anonymous reads.
3. **No token needed.** A public repository's release attachments are served at
   `https://github.com/OWNER/NAME/releases/download/vX.Y.Z/NAME` (redirected to GitHub's storage),
   which does not count against the API limit. Without a `token_file` the GitHub source now
   fetches the checksum files (and, on the bastion's install, the binaries) there: one request a
   file, no API call. A draft or missing release is 404 there and fails the check ("release vX has
   no SHA256SUMS (not published yet, or a draft)"; the API path refuses a draft as invalid
   metadata). No credential is ever sent to that address, and only that branch may contact
   GitHub's web origin.
   This covers the broker's checks, the bastion's install and every CLI's own comparison, so a
   fleet upgrading at once no longer draws on the limit either.
4. **With a `token_file`** (a private repository) the API path is unchanged: a download address
   would not serve private attachments.
5. **A used-up API limit is named**: a 403 or 429 with `X-RateLimit-Remaining: 0` reads
   "rate limit used up … until HH:MM UTC" instead of a bare HTTP status. It can now only come
   from a source that uses the API: one with a token, an `api` that is not api.github.com, or
   the second source.

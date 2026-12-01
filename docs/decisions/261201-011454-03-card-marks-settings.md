# The blocklist cannot be complete; the card marks every setting the host chose

- Date: 2026-12-01
- Decided by: a contributor (AI agent), from a second security review
- Status: built on branch `envset-names`, not released

The set of environment names that change how some program runs is open-ended: any program can
read any variable (a Makefile's `VAR ?= …` takes it from the environment, MSBuild turns every
variable into a property, an application reads `API_HOST` and sends its token there). No list
can cover them all, and the blocklist is not claimed to. It removes the well-known ones so that
they cannot be approved by accident; the owner's card is the real barrier.

So the card now says, for every name an edit adds or replaces (or that the owner renames it to)
that is **not shaped like a credential**, in a group of its own and with a warning: "Settings,
not credentials: set by the host; a setting like this can change where a command sends
credentials or what it runs — approve only if you expected it." Credential-shaped is: ending in
`_TOKEN`, `_KEY`, `_SECRET`, `_PASSWORD`, `_PASS`, `_PASSPHRASE`, `_SALT`, `_CREDENTIAL(S)`,
`_DSN`, `_USER`, `_USERNAME` or `_ID` (also with one qualifier after the credential word),
`APP_*`, a Bundler gem-source credential, a Cargo or Poetry token (`envset.CredentialShaped`,
the page's `credentialShaped`, both in the shared vectors). `_URL` is not credential-shaped on
purpose: a URL says where a command connects.

- Display only: it is not a class that is signed or enforced. The page computes it itself;
  the summary also appears in what the owner reviews before the tap.
- A renamed key says "value chosen by the host, sent as ORIGINAL".
- Replaced values are marked too, not only added names: changing the value of `DB_HOST` is
  exactly how a credential is redirected.
- `aqmas set check` lists the settings in a file, so an agent can leave them in the app's own
  `.env` before proposing.

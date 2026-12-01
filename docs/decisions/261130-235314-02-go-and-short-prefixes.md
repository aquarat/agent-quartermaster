# Short tool prefixes match the tool's own names, not every word that starts the same

- Date: 2026-11-30
- Decided by: a contributor (AI agent), for Forgejo #2
- Status: built on branch `envset-names`, not released

The 0.12 block-list refused every name starting with `GO`, `SHEL`, `HIST`, `TERM`, `VIM`,
`RUST`, `EDITOR` or `PROMPT`, so `GOOGLE_API_KEY`, `SHELF_API_KEY`, `VIMEO_API_KEY` or
`PROMPTLAYER_API_KEY` could not be stored.

These tools name their settings as their own word followed by capitals with no underscore
(`GOPATH`, `GOFLAGS`, `GO111MODULE`, `HISTFILE`, `TERMINFO`, `VIMINIT`, `RUSTFLAGS`,
`LESSOPEN`, `PS1`, `PROMPT`), plus a few underscore namespaces (`CGO_*`, `RUSTC_*`,
`RUSTUP_*`, `RUST_*`, `TERM_*`, `PROMPT_*`) and exact names (`SHELL`, `SHELLOPTS`,
`TERMINFO_DIRS`, `EDITOR`, `MYVIMRC`, `EXINIT`). The never list now says exactly that
(`neverWords`, `neverPrefixes`, `neverExact` in `internal/envset/names.go`): a vendor
credential has an underscore after the vendor's word and is no longer caught. Matching Go's
variables by pattern rather than by a list of today's names also covers variables Go adds later
(`GOFIPS140`, `GOCACHEPROG`, `GOPACKAGESDRIVER`).

Accepted cost: a name that is one word starting with such a tool word (`GOOGLE`, `TERMINAL`,
`HISTORY` alone) stays refused.

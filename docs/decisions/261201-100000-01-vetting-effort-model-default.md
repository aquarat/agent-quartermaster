# The vetters' default effort is the model's own

- Date: 2026-12-01
- Decided by: the owner ("The default reasoning effort should be the default for that model (not
  low, as it currently is)"), design by an AI agent
- Status: built
- Replaces: the setup form's default effort `low` for the Anthropic and OpenAI vetters
  (`261130-222608-02-vetting-setup-from-the-web-ui.md`; the owner's 2026-11-30 choice of "low
  effort" in `261130-123802-01-llm-vetting-phase-1.md` stays the record of what was installed
  then).

**What**: the effort selects of "Set up LLM vetting" start at **"The model's default"**, listed
first, which is the empty value: the runner writes no `effort` / `reasoning_effort` line and the
vetting service sends no effort parameter (`output_config.effort` is `omitempty`;
`reasoning` is left out when empty, `internal/vet/adapters.go`), so the provider applies the
default it chose for that model (for example `medium` on Claude Opus 5.5 and Haiku 5.5, `high`
on Sonnet 5.5). The levels offered:

- Anthropic: `low`, `medium`, `high`, `xhigh`, `max`. When the model was picked from the model
  list (`261201-100000-04`) and the list carries the model's effort capabilities, only the levels
  it supports are offered; a model that supports no effort parameter offers only the default.
- OpenAI: `minimal`, `low`, `medium`, `high`, as before, after the default.

**Existing installations** keep what they signed: the form starts from the installed
configuration, and an effort the list does not offer (or no longer offers for the chosen model)
stays selected, shown as "<level> (as set up)", so running the setup again never changes an
effort the owner did not touch.

**Why**: the provider's default is tuned per model and changes with it (Opus 5.5 lowered it to
`medium`); a fixed `low` silently ran every model below its intended level. Sending nothing is
also what makes "default" mean the same thing for a model chosen later.

**Not changed**: the runner's parameter pattern (`^[a-z]{0,16}$`), the signed parameter schema,
replays' `effort` / `reasoning_effort` parameters.

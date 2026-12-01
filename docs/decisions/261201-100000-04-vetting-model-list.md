# The setup form lists the models a stored key can use

- Date: 2026-12-01
- Decided by: the owner ("The model ID needs to be selectable once the API key has been added"),
  design by an AI agent
- Status: built
- Replaces: the free-text Model fields of "Set up LLM vetting" for vetters whose key is stored
  (`261130-222608-02-vetting-setup-from-the-web-ui.md`); a typed ID stays possible.

**What**:

1. **A read-only vetapi operation**, `GET /v1/models?vetter=V` → `ModelList`. Only the vetting
   service holds the keys, so it fetches the list itself, with the vetter's own HTTP client (the
   egress proxy, the timeouts, the local server's certificate pin, never a proxy from the
   environment) and the same headers as its calls; raw HTTPS as everywhere in the vetter.
   - Anthropic: `GET /v1/models`, `limit=100`, following `has_more` / `last_id` with
     `after_id`, at most 10 pages. Each model's `id`, `display_name`, `created_at` and the effort
     levels its `capabilities.effort` marks supported (`low` … `max`). Parsed field by field:
     a missing or oddly shaped field means "not known", never an error; an effort object that is
     `supported: false` means the model takes no effort parameter.
   - OpenAI on an API key: `GET /v1/models`, IDs and `created`. Models whose ID names
     embeddings, speech (`tts`, `whisper`, `transcribe`, `audio`, `speech`, `realtime`), images
     (`dall-e`, `image`, `sora`), moderation or legacy completions (`davinci`, `babbage`) are left
     out and counted; the filter is by name and deliberately conservative, and "Other…" takes
     any ID it hides or misses. No effort information (OpenAI does not publish it there).
   - OpenAI on the ChatGPT plan: **no list** (409 `unavailable`); no endpoint is invented.
   - Local (llama-server): `GET /v1/models` (`data[].id`, `models[].model`/`name`), through
     the certificate pin.
   - Bounds: 1 MiB per page (a larger answer is an error, not a cut list), 500 models, IDs
     matching the setup's model pattern only, display names plain text of at most 120
     characters. A list is kept 10 minutes (a failure is not), so a page reload does not ask the
     provider again. Errors: 409 when the vetter does not run with a key (no key file, switched
     off, not configured, the plan), 502 when the provider cannot be reached or refuses, with
     the HTTP status and the provider's error *type* only (an error message could echo a key).
     Nothing is written to the calls table; the key is never in an answer or a log line.
2. **A broker route**, `GET /api/ui/vetting/models?provider=V`, session-authenticated like the
   other `/api/ui/vetting/*` reads, no passkey (it changes nothing). It re-checks what the service
   returns and always answers 200 for a known provider, with `available: false` and a reason
   when there is no list.
3. **The form**: when the runner reports a stored key for the vetter (and, for OpenAI, the
   installed setup uses a key), the Model field becomes a select of the listed models, newest
   first, "Display name (id)", preselecting the installed model, plus "Other…" (a typed ID,
   still checked against the model pattern). Before a key is stored (first setup) the field
   stays text and says that the list appears once the key is stored: run the setup again to
   choose from it. For Anthropic the Effort select then offers only the levels the chosen
   listed model supports, only the default for a model without effort support, and every level
   for a typed model; an effort the installed model was set up with stays "(as set up)" while
   that model is chosen, and a choice another model does not take falls back to the model's
   default. (This makes precise, for a model picked from the list, the "(as set up)" rule of
   `261201-100000-01`: kept for the installed model, not carried over to another.)

**Mixed versions** (degrade, never break): a broker newer than its vetting service gets 404 for
the operation (a service is restarted with the new binary by "Set up LLM vetting", not by every
broker update) and answers "the vetting service is older than this page … type the model ID";
the form keeps its text field. A page served by an older broker gets 404 from the route and does
the same. A list that fails for any other reason says why under the field.

**Why the vetting service**: it is the only holder of the keys; the broker must not see them,
and the browser could not reach the provider with them anyway. A periodic or start-up fetch was
not chosen: the list matters only while the owner is in the form.

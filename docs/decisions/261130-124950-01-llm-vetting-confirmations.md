Superseded in part (item 7, for the OpenAI vetter) by 261130-213846-01-openai-vetter-on-chatgpt-plan.md

# LLM vetting Phase 1: the owner's confirmations

- Date: 2026-11-30
- Decided by: the owner, confirming the open decisions of `docs/LLM-VETTING.md` §10 (relayed by
  the lead in two messages the same day)
- Status: built (Phase 1, shadow votes only; not yet released)
- Supersedes in part: `261130-123802-01-llm-vetting-phase-1.md`, which left the opt-in of every
  organisation off until switched on; that default is replaced by item 3 below.

1. **Placement**: the vetting service runs on the bastion as its own service and Unix user, as
   proposed. It is the `vet` command of the `aqmasd` binary rather than a second binary, so the
   release and update machinery keeps shipping one broker binary (`docs/LLM-VETTING.md` §1).
2. **Local vetter**: an open-weights mixture-of-experts model (Qwen3.6-35B-A3B, thinking disabled)
   served by `llama-server` on a LAN machine the site's private notes name. Its vote is
   shadow-only and never approves anything. The endpoint URL and its API key are configuration the
   owner sets; the repository holds only serving instructions.
3. **Opt-in**: everything goes to all three vetters, for every organisation (client organisations
   included), nothing withheld. The per-organisation setting and the field-withholding mechanism
   stay, so this can be narrowed; "everything" is the default.
4. **Retention**: one year (365 days), still outside the bastion's backups.
5. **Cost**: "cost is not a concern". A spending cap is optional and **off by default**; the
   mechanism stays (a per-provider monthly cap can be set) and every call's tokens and cost are
   still logged. Provider-side spending limits are described in the documentation as an option.
   This replaces the USD 30 per provider per month proposed in the design.
6. **Models**: Anthropic `claude-sonnet-5-5` at effort `low`; OpenAI's newest `gpt-*-astra`,
   checked on 2026-11-30 at the provider's model list: `gpt-6.2-astra`. Pinned in configuration.
7. **Access**: API keys, not subscription clients. The owner creates one Anthropic and one OpenAI
   API key for the vetter.
8. **Retention at the providers**: their defaults for now (no zero-data-retention agreement).

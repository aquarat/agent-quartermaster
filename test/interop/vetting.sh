# LLM vetting, shadow mode (docs/LLM-VETTING.md), with the real binaries: `aqmasd vet serve`
# with fake providers (test/interop/fakellm.ts) for all three vetters, and the broker of run.sh
# handing it every request. Sourced by run.sh: vet_start runs before the broker starts (its
# configuration names the socket), vet_check at the end of the suite.

vet_start() {
	PL=$(free_port)
	mkdir -p "$T/vet/keys"
	chmod 700 "$T/vet" "$T/vet/keys"
	printf %s interop-anthropic-key >"$T/vet/keys/anthropic.key"
	printf %s interop-openai-key >"$T/vet/keys/openai.key"
	printf %s interop-local-key >"$T/vet/keys/local.key"
	chmod 600 "$T"/vet/keys/*
	FAKELLM_LOG=$T/vet/fakellm.jsonl bun "$ROOT/test/interop/fakellm.ts" "$PL" >"$T/vet/fakellm.out" 2>&1 &
	PIDS+=($!)
	cat >"$T/vet/config.toml" <<EOF
enabled = true
socket = "$T/vet/vet.sock"
db = "$T/vet/vet.db"
retention_days = 365

[anthropic]
base_url = "http://127.0.0.1:$PL"
allow_insecure_base_url = true  # test only: the fake providers speak plain HTTP
model = "claude-sonnet-5-5"
key = "$T/vet/keys/anthropic.key"
timeout_seconds = 10

[openai]
base_url = "http://127.0.0.1:$PL"
allow_insecure_base_url = true
model = "gpt-6.2-astra"
key = "$T/vet/keys/openai.key"
timeout_seconds = 10

[local]
base_url = "http://127.0.0.1:$PL"
allow_insecure_base_url = true
model = "qwen-interop"
key = "$T/vet/keys/local.key"
timeout_seconds = 10

[prices."anthropic/claude-sonnet-5-5"]
version = "interop"
input = 2.0
output = 10.0
cache_read = 0.1
cache_write = 2.5

[prices."openai/gpt-6.2-astra"]
version = "interop"
input = 8.0
output = 40.0
cache_read = 0.4
cache_write = 10.0
EOF
	for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$PL") 2>/dev/null && break; sleep 0.1; done
	"$AQMASD" vet serve -config "$T/vet/config.toml" >"$T/vet/serve.log" 2>&1 &
	PIDS+=($!)
	for _ in $(seq 50); do [[ -S $T/vet/vet.sock ]] && break; sleep 0.1; done
	[[ -S $T/vet/vet.sock ]] || { cat "$T/vet/serve.log"; fail "vetting service did not start"; }
	[[ $(stat -c %a "$T/vet/vet.sock") == 660 ]] || fail "vetting socket mode $(stat -c %a "$T/vet/vet.sock")"
	ok "vetting service up (fake providers on :$PL)"
}

vet_check() {
	local vet=("$AQMASD" vet)
	# Labels are attached by the broker's minute tick: wait for an approved SSH request's label.
	for _ in $(seq 90); do
		"${vet[@]}" export -config "$T/vet/config.toml" >"$T/vet/export.jsonl" 2>"$T/vet/export.err" || true
		grep -q '"outcome":"approved"' "$T/vet/export.jsonl" && break
		sleep 1
	done
	bun -e '
		const recs = (await Bun.file(process.argv[1]).text()).trim().split("\n").map((l) => JSON.parse(l));
		const kinds = new Set(recs.map((r) => r.input.kind));
		for (const k of ["enrollment", "ssh"]) if (!kinds.has(k)) throw new Error("no " + k + " input; kinds: " + [...kinds]);
		const ssh = recs.filter((r) => r.input.kind === "ssh");
		const full = ssh.find((r) => ["anthropic", "openai", "local"].every((v) => ["action/1", "story/1"].every((p) =>
			r.calls.some((c) => c.vetter === v && c.prompt === p && c.outcome === "ok" && c.verdict && c.request && c.response))));
		if (!full) throw new Error("no SSH input with an ok verdict from every vetter and prompt");
		const action = full.calls.find((c) => c.prompt === "action/1");
		if (action.request.includes("\"claims\"") || action.request.includes("claims\\\"")) throw new Error("action/1 saw the claims");
		if (!ssh.some((r) => r.labels.some((l) => l.outcome === "approved" && l.decided_by === "owner-tap"))) throw new Error("no owner-tap approval label");
		if (!full.calls.some((c) => c.vetter === "openai" && c.cost_microusd > 0)) throw new Error("no cost recorded");
	' "$T/vet/export.jsonl" || { cat "$T/vet/serve.log"; fail "vetting export"; }
	local keys=(-e interop-anthropic-key -e interop-openai-key -e interop-local-key)
	! grep -qF "${keys[@]}" "$T/vet/export.jsonl" "$T/vet/vet.db" || fail "an API key is in the vetting log"
	! grep -qF "${keys[@]}" "$T/vet/fakellm.jsonl" || fail "an API key is in a request body"
	ok "vetting: every request vetted by three vetters with two prompts, labels attached, no key logged"

	# A replay of the SSH inputs against the local vetter only, compared with the live votes.
	local run
	run=$("${vet[@]}" replay -config "$T/vet/config.toml" --kind ssh --vetter local --prompt action/1 --note interop) || fail "replay"
	for _ in $(seq 50); do
		"${vet[@]}" compare -config "$T/vet/config.toml" shadow "$run" >"$T/vet/compare.txt" 2>&1 || true
		grep -Eq 'pairs [1-9]' "$T/vet/compare.txt" && break
		sleep 0.2
	done
	grep -Eq 'pairs [1-9]' "$T/vet/compare.txt" || { cat "$T/vet/compare.txt"; fail "replay produced nothing to compare"; }
	ok "vetting: replay $run compared with the live votes"
}

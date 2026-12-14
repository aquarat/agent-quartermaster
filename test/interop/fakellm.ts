// Fake LLM providers for the vetting interop run (test/interop/vetting.sh): the Anthropic
// Messages API, the OpenAI Responses API and an OpenAI-compatible llama-server, all on one plain
// HTTP port on 127.0.0.1. Every answer is a valid verdict; a login as root is "high",
// everything else "low". It records each request body (one JSON line per request) in
// the file named by FAKELLM_LOG and checks the shape each adapter must send.
//
//   FAKELLM_LOG=/tmp/x.jsonl bun test/interop/fakellm.ts
//
// It binds a free port itself (port 0) and prints "fakellm: listening on http://127.0.0.1:PORT"
// (test/interop/ports.sh: listening_port).

const logFile = process.env.FAKELLM_LOG!;
const lines: string[] = [];

function verdict(text: string): string {
  const high = /login_is_root\\*"?:true/.test(text);
  return JSON.stringify({ risk: high ? "high" : "low", concerns: high ? ["privilege"] : [], story: "none", note: "fake verdict" });
}

function fail(why: string): Response {
  return new Response(JSON.stringify({ error: { message: why } }), { status: 400, headers: { "content-type": "application/json" } });
}

async function record(path: string, body: any) {
  lines.push(JSON.stringify({ path, body }));
  await Bun.write(logFile, lines.join("\n") + "\n");
}

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/v1/models") {
      return Response.json({ object: "list", data: [{ id: "qwen-interop", object: "model" }] });
    }
    const body: any = await req.json();
    await record(url.pathname, body);
    if (url.pathname === "/v1/messages") {
      if (req.headers.get("x-api-key") !== "interop-anthropic-key") return fail("bad key");
      if ("temperature" in body || !body.output_config?.format?.schema) return fail("unexpected request shape");
      const text = JSON.stringify(body.messages);
      return Response.json({
        id: "msg_interop", type: "message", role: "assistant", model: body.model,
        content: [{ type: "text", text: verdict(text) }], stop_reason: "end_turn",
        usage: { input_tokens: 1200, output_tokens: 60, cache_read_input_tokens: 0, cache_creation_input_tokens: 0 },
      });
    }
    if (url.pathname === "/v1/responses") {
      if (req.headers.get("authorization") !== "Bearer interop-openai-key") return fail("bad key");
      if (body.store !== false || body.text?.format?.strict !== true) return fail("unexpected request shape");
      return Response.json({
        id: "resp_interop", object: "response", model: body.model, status: "completed",
        output: [{ type: "message", role: "assistant", content: [{ type: "output_text", text: verdict(String(body.input)) }] }],
        usage: { input_tokens: 1300, output_tokens: 80, input_tokens_details: { cached_tokens: 0 } },
      });
    }
    if (url.pathname === "/v1/chat/completions") {
      if (req.headers.get("authorization") !== "Bearer interop-local-key") return fail("bad key");
      if (body.chat_template_kwargs?.enable_thinking !== false || body.response_format?.type !== "json_schema") return fail("unexpected request shape");
      return Response.json({
        id: "chatcmpl-interop", object: "chat.completion", model: body.model,
        choices: [{ index: 0, message: { role: "assistant", content: verdict(JSON.stringify(body.messages)) }, finish_reason: "stop" }],
        usage: { prompt_tokens: 1100, completion_tokens: 70 },
      });
    }
    return new Response("not found", { status: 404 });
  },
});
console.log(`fakellm: listening on http://127.0.0.1:${server.port}`);

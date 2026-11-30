package vet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

const cliUsage = `usage: aqmasd vet <command> [-config PATH] ...

  serve    [-config PATH]
  replay   [-config PATH] [--from D] [--to D] [--kind K,...] [--scope ID] [--input ID ...]
           --vetter V [--model M] [--prompt P ...] [--param k=v ...] [--repeat N]
           [--max-cost USD] [--note TEXT]
  replay   [-config PATH] --inputs FILE.jsonl --vetter V ...      (synthetic inputs)
  compare  [-config PATH] RUN_A RUN_B                              ("shadow" = the live votes)
  export   [-config PATH] [--from D] [--to D] [--scope ID] > shadow.jsonl
  purge    [-config PATH] (--scope ID | --before YYYY-MM-DD | --all)
  health   [-config PATH]                     the running service's health (JSON)
  chatgpt-login  [-config PATH] [--no-test]   sign the OpenAI vetter in to a ChatGPT plan
                                              (the Shadow votes page does this too)
  chatgpt-status [-config PATH]
  chatgpt-logout [-config PATH] [--forget]    revoke the sign-in and remove it (whatever
                                              [openai] auth says; --forget deletes the file)

Run as the vetting service's user. Every command but serve talks to the running service.
`

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// Main runs `aqmasd vet ARGS`. It returns the exit code: 0 ok, 1 error, 2 usage.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stderr, cliUsage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("aqmasd vet "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, cliUsage) }
	cfgPath := fs.String("config", DefaultConfigPath, "configuration file")
	usageErr := func(msg string) int {
		if msg != "" {
			fmt.Fprintln(stderr, "aqmasd vet:", msg)
		}
		fmt.Fprint(stderr, cliUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "aqmasd vet:", err)
		return 1
	}
	switch cmd {
	case "serve":
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return usageErr("")
		}
		if os.Geteuid() == 0 {
			return fail(errors.New("refusing to run the vetting service as root: run it as its own user"))
		}
		log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := Serve(ctx, *cfgPath, Options{Logger: log}); err != nil {
			return fail(err)
		}
		return 0
	case "replay":
		var f vetapi.Filter
		var kinds, inputIDs, prompts, params multi
		var req vetapi.ReplayRequest
		var inputsFile string
		fs.StringVar(&f.From, "from", "", "inputs created at or after (RFC 3339 or YYYY-MM-DD)")
		fs.StringVar(&f.To, "to", "", "inputs created before")
		fs.Var(&kinds, "kind", "kinds, comma-separated (repeatable)")
		fs.StringVar(&f.Scope, "scope", "", "scope (organisation ID or installation)")
		fs.Var(&inputIDs, "input", "an input ID (repeatable)")
		fs.StringVar(&inputsFile, "inputs", "", "synthetic inputs: a JSONL file of inputs or export records")
		fs.StringVar(&req.Vetter, "vetter", "", "anthropic, openai or local")
		fs.StringVar(&req.Model, "model", "", "model (default: the configured one)")
		fs.Var(&prompts, "prompt", "prompt (repeatable; default every prompt)")
		fs.Var(&params, "param", "adapter parameter k=v (repeatable)")
		fs.IntVar(&req.Repeat, "repeat", 1, "send each input N times (1..5)")
		fs.Float64Var(&req.MaxCostUSD, "max-cost", 0, "stop the run at this cost (USD; 0 = no limit)")
		fs.StringVar(&req.Note, "note", "", "note")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return usageErr("")
		}
		if req.Vetter == "" {
			return usageErr("--vetter is required")
		}
		if req.Repeat < 1 || req.Repeat > 5 {
			return usageErr("--repeat must be 1..5")
		}
		for _, k := range kinds {
			for _, x := range strings.Split(k, ",") {
				if x = strings.TrimSpace(x); x != "" {
					f.Kinds = append(f.Kinds, x)
				}
			}
		}
		f.InputIDs = inputIDs
		req.Filter, req.Prompts = f, prompts
		if len(params) > 0 {
			req.Params = map[string]string{}
			for _, p := range params {
				k, v, ok := strings.Cut(p, "=")
				if !ok || k == "" {
					return usageErr("--param takes k=v")
				}
				req.Params[k] = v
			}
		}
		req.StartedBy = "operator"
		if u := os.Getenv("USER"); u != "" {
			req.StartedBy = "operator:" + u
		}
		if inputsFile != "" && (f.From != "" || f.To != "" || len(f.Kinds) > 0 || f.Scope != "" || len(f.InputIDs) > 0) {
			return usageErr("--inputs cannot be combined with a filter")
		}
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			return fail(err)
		}
		var id string
		if inputsFile != "" {
			inputs, err := readInputsFile(inputsFile)
			if err != nil {
				return fail(err)
			}
			id, err = startSyntheticRun(cfg.clientSocket(), req, inputs)
			if err != nil {
				return fail(err)
			}
		} else {
			id, err = vetapi.NewClient(cfg.clientSocket()).StartRun(context.Background(), req)
			if err != nil {
				return fail(err)
			}
		}
		fmt.Fprintln(stdout, id)
		return 0
	case "compare":
		if err := fs.Parse(rest); err != nil || fs.NArg() != 2 {
			return usageErr("compare takes two run IDs")
		}
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			return fail(err)
		}
		c, err := vetapi.NewClient(cfg.clientSocket()).Compare(context.Background(), fs.Arg(0), fs.Arg(1))
		if err != nil {
			return fail(err)
		}
		printCompare(stdout, c)
		return 0
	case "export":
		var from, to, scope string
		fs.StringVar(&from, "from", "", "inputs created at or after")
		fs.StringVar(&to, "to", "", "inputs created before")
		fs.StringVar(&scope, "scope", "", "scope")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return usageErr("")
		}
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			return fail(err)
		}
		q := url.Values{}
		for k, v := range map[string]string{"from": from, "to": to, "scope": scope} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if err := vetapi.NewClient(cfg.clientSocket()).Export(context.Background(), q, stdout, nil); err != nil {
			return fail(err)
		}
		return 0
	case "purge":
		var p vetapi.PurgeRequest
		var all bool
		fs.StringVar(&p.Scope, "scope", "", "delete one scope's data")
		fs.StringVar(&p.Before, "before", "", "delete data of inputs created before YYYY-MM-DD")
		fs.BoolVar(&all, "all", false, "delete everything")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return usageErr("")
		}
		if all == (p.Scope != "" || p.Before != "") {
			return usageErr("purge takes --scope and/or --before, or --all")
		}
		if p.Before != "" {
			if _, err := time.Parse(time.DateOnly, p.Before); err != nil {
				return usageErr("--before takes YYYY-MM-DD")
			}
		}
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			return fail(err)
		}
		res, err := vetapi.NewClient(cfg.clientSocket()).Purge(context.Background(), p)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "deleted %d inputs, %d calls, %d labels\n", res.Inputs, res.Calls, res.Labels)
		return 0
	case "health":
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return usageErr("")
		}
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			return fail(err)
		}
		h, err := vetapi.NewClient(cfg.clientSocket()).Health(context.Background())
		if err != nil {
			return fail(err)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(h)
		return 0
	case "chatgpt-login", "chatgpt-status", "chatgpt-logout":
		noTest, forget := false, false
		if cmd == "chatgpt-login" {
			fs.BoolVar(&noTest, "no-test", false, "skip the test call after signing in")
		}
		if cmd == "chatgpt-logout" {
			fs.BoolVar(&forget, "forget", false, "also delete the sign-in file (client and host IDs included)")
		}
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return usageErr("")
		}
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			return fail(err)
		}
		switch cmd {
		case "chatgpt-login":
			err = chatgptLoginCommand(cfg, os.Stdin, stdout, !noTest)
		case "chatgpt-status":
			err = chatgptStatusCommand(cfg, stdout)
		default:
			err = chatgptLogoutCommand(cfg, stdout, forget)
		}
		if err != nil {
			return fail(err)
		}
		return 0
	}
	return usageErr(fmt.Sprintf("unknown command %q", cmd))
}

// readInputsFile reads synthetic inputs: one JSON object per line, either a bare Input or an
// export Record (its `input` is used). The exact bytes of each input are kept.
func readInputsFile(path string) ([]json.RawMessage, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	var out []json.RawMessage
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var probe struct {
			Schema string          `json:"schema"`
			Input  json.RawMessage `json:"input"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, n, err)
		}
		switch probe.Schema {
		case vetapi.RecordSchema:
			if len(probe.Input) == 0 {
				return nil, fmt.Errorf("%s:%d: record without input", path, n)
			}
			out = append(out, append(json.RawMessage(nil), probe.Input...))
		case vetapi.InputSchema:
			out = append(out, append(json.RawMessage(nil), line...))
		default:
			return nil, fmt.Errorf("%s:%d: neither an input nor a record", path, n)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no inputs", path)
	}
	return out, nil
}

// startSyntheticRun posts a replay with synthetic inputs, keeping each input's exact bytes
// (vetapi.Client would re-encode them through vetapi.Input).
func startSyntheticRun(socket string, req vetapi.ReplayRequest, inputs []json.RawMessage) (string, error) {
	w := replayWire{Filter: req.Filter, Vetter: req.Vetter, Model: req.Model, Prompts: req.Prompts, Params: req.Params,
		Repeat: req.Repeat, MaxCostUSD: req.MaxCostUSD, Note: req.Note, StartedBy: req.StartedBy, Inputs: inputs}
	body, err := marshalBody(w) // no HTML escaping: the inputs' bytes stay as they are
	if err != nil {
		return "", err
	}
	hc := &http.Client{Timeout: time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	resp, err := hc.Post("http://vet/v1/runs", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		RunID   string `json:"run_id"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusAccepted {
		if out.Message == "" {
			out.Message = resp.Status
		}
		return "", fmt.Errorf("vetting service: %s", out.Message)
	}
	return out.RunID, nil
}

func printCompare(w io.Writer, c vetapi.Compare) {
	fmt.Fprintf(w, "A %s\nB %s\npairs %d, same risk %d\n", c.A, c.B, c.Inputs, c.SameRisk)
	fmt.Fprintf(w, "labeled %d: A agrees with the owner %d, B %d\n", c.Labeled, c.AgreeA, c.AgreeB)
	fmt.Fprintf(w, "%-10s", "A \\ B")
	for _, r := range vetapi.Risks {
		fmt.Fprintf(w, "%9s", r)
	}
	fmt.Fprintln(w)
	for _, a := range vetapi.Risks {
		fmt.Fprintf(w, "%-10s", a)
		for _, b := range vetapi.Risks {
			fmt.Fprintf(w, "%9d", c.Matrix[a][b])
		}
		fmt.Fprintln(w)
	}
	if len(c.Different) > 0 {
		fmt.Fprintln(w, "different:")
		for _, id := range c.Different {
			fmt.Fprintln(w, " ", id)
		}
	}
}

package execspec

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

func TestValidate(t *testing.T) {
	ok := []Spec{
		{Argv: []string{"systemctl", "status", "nginx.service"}},
		{Argv: []string{"/usr/bin/printf", "%s;$HOME*", "", "café ünïcode", `"quoted" 'single' \back`}},
		{Argv: []string{"crontab", "-"}, Stdin: []byte("0 * * * * true\n")},
		{Argv: []string{"git", "log"}, Cwd: "/srv/app", Env: []string{"APP_MODE=x y", "SYSTEMD_COLORS=0"}},
	}
	for _, s := range ok {
		if err := s.Validate(); err != nil {
			t.Errorf("%q: %v", s.Argv, err)
		}
	}
	bad := map[string]Spec{
		"empty":         {},
		"empty argv0":   {Argv: []string{""}},
		"dash argv0":    {Argv: []string{"-x"}},
		"newline":       {Argv: []string{"echo", "a\nb"}},
		"tab":           {Argv: []string{"echo", "a\tb"}},
		"bidi":          {Argv: []string{"echo", "a‮b"}},
		"zero width":    {Argv: []string{"echo", "a​b"}},
		"invalid utf8":  {Argv: []string{"echo", "\xff"}},
		"relative cwd":  {Argv: []string{"ls"}, Cwd: "srv"},
		"dotdot cwd":    {Argv: []string{"ls"}, Cwd: "/srv/../etc"},
		"PATH":          {Argv: []string{"ls"}, Env: []string{"PATH=/tmp"}},
		"LD_PRELOAD":    {Argv: []string{"ls"}, Env: []string{"LD_PRELOAD=x"}},
		"lowercase env": {Argv: []string{"ls"}, Env: []string{"foo=1"}},
		"twice":         {Argv: []string{"ls"}, Env: []string{"APP_A=1", "APP_A=2"}},
		"no equals":     {Argv: []string{"ls"}, Env: []string{"APP_A"}},
		"stdin size":    {Argv: []string{"cat"}, Stdin: make([]byte, MaxStdin+1)},
		"many words":    {Argv: make([]string, MaxWords+1)},
	}
	bad["many words"].Argv[0] = "x"
	for name, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEncodingsAndFlags(t *testing.T) {
	if got := EncodeArgv([]string{"a", `b"c`, "<&>"}); got != `["a","b\"c","<&>"]` {
		t.Fatal(got)
	}
	if got := EncodeEnv([]string{"B=2", "A=1"}); got != `["A=1","B=2"]` {
		t.Fatal(got)
	}
	if _, err := DecodeList(`["a", "b"]`); err == nil {
		t.Fatal("non-canonical list accepted")
	}
	cases := map[string]string{
		"systemctl":       "",
		"/usr/bin/sudo":   "privilege",
		"bash":            "interpreter",
		"python3.12":      "interpreter",
		"xargs":           "indirect",
		"/usr/bin/find":   "indirect",
		"/opt/x/nonsense": "",
	}
	for a0, want := range cases {
		if got := FlagText(Flags("alice", false, a0)); got != want {
			t.Errorf("%s: %q, want %q", a0, got, want)
		}
	}
	if got := FlagText(Flags("root", true, "sudo")); got != "high-risk-target,privilege,root" {
		t.Fatal(got)
	}
	if High([]string{FlagIndirect}) || !High([]string{FlagRoot}) {
		t.Fatal("tiers")
	}
}

func testSigner(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTicketAndForceCommand(t *testing.T) {
	ca := testSigner(t)
	tk := Ticket{V: 1, Grant: "g1", Target: "web-1", User: "alice", Argv: []string{"printf", "%s|", "a b"}, Env: []string{"APP_X=1"},
		StdinBytes: 3, StdinSHA256: StdinSHA256([]byte("abc")), NotAfter: 1700000000, Nonce: NewNonce()}
	tok, err := SignTicket(tk, ca)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseTicket(tok, ca.PublicKey())
	if err != nil || got.Argv[2] != "a b" || got.StdinSHA256 != tk.StdinSHA256 {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := ParseTicket(tok, testSigner(t).PublicKey()); err == nil {
		t.Fatal("another key verified the ticket")
	}
	p, s, _ := strings.Cut(tok, ".")
	if _, err := ParseTicket(p+"A."+s, ca.PublicKey()); err == nil {
		t.Fatal("changed payload accepted")
	}
	// The same key signing an SSH certificate does not produce a ticket signature and vice versa.
	sig, _ := ca.Sign(rand.Reader, []byte(p))
	if err := ca.PublicKey().Verify(append([]byte(TicketDomain), []byte(p)...), sig); err == nil {
		t.Fatal("domain separation")
	}
	fc, err := ForceCommand(Helper{Path: ".local/bin/aqmas", CAFile: "/etc/ssh/aqmas_user_ca.pub"}, tok)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(fc, "'\"$`\\;&|<>*?[]{}()~!#\n") {
		t.Fatalf("forced command needs quoting: %s", fc)
	}
	h, tok2, err := ParseForceCommand(fc)
	if err != nil || tok2 != tok || h.CAFile != "/etc/ssh/aqmas_user_ca.pub" || h.Path != ".local/bin/aqmas" {
		t.Fatal(err, h)
	}
	for _, bad := range []Helper{{Path: "~/aqmas"}, {Path: "a b"}, {Path: "-x"}, {Path: "../aqmas"}, {Path: "x", CAFile: "$HOME/ca"}} {
		if _, err := ForceCommand(bad, tok); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func i64(n int64) *int64 { return &n }

func testTemplate() api.ExecTemplate {
	return api.ExecTemplate{
		ID: strings.Repeat("a", 32), Name: "unit-status", Targets: []string{strings.Repeat("b", 32)}, Users: []string{"alice"},
		Argv: []string{"systemctl", "status", "--no-pager", "--lines={lines}", "{unit}"},
		Params: []api.ExecParam{
			{Name: "lines", Type: "int", Min: i64(1), Max: i64(500)},
			{Name: "unit", Type: "enum", Values: []string{"nginx.service", "postgresql.service"}},
		},
		Approval: ApprovalAuto, MaxPerHour: 60,
	}
}

func TestTemplates(t *testing.T) {
	tp := testTemplate()
	if err := ValidateTemplate(tp); err != nil {
		t.Fatal(err)
	}
	set, user := strings.Repeat("b", 32), "alice"
	yes := [][]string{
		{"systemctl", "status", "--no-pager", "--lines=50", "nginx.service"},
		{"systemctl", "status", "--no-pager", "--lines=500", "postgresql.service"},
	}
	no := [][]string{
		{"systemctl", "status", "--no-pager", "--lines 50", "nginx.service"},
		{"systemctl", "status", "--no-pager", "--lines=050", "nginx.service"},
		{"systemctl", "status", "--no-pager", "--lines=501", "nginx.service"},
		{"systemctl", "status", "--no-pager", "--lines=", "nginx.service"},
		{"systemctl", "status", "--no-pager", "--lines=5", "sshd.service"},
		{"systemctl", "status", "--no-pager", "--lines=5"},
		{"systemctl", "stop", "--no-pager", "--lines=5", "nginx.service"},
	}
	for _, a := range yes {
		if !Match(tp, set, user, Spec{Argv: a}) {
			t.Errorf("no match: %q", a)
		}
	}
	for _, a := range no {
		if Match(tp, set, user, Spec{Argv: a}) {
			t.Errorf("match: %q", a)
		}
	}
	if Match(tp, set, "bob", Spec{Argv: yes[0]}) || Match(tp, strings.Repeat("c", 32), user, Spec{Argv: yes[0]}) ||
		Match(tp, set, user, Spec{Argv: yes[0], Env: []string{"APP_A=1"}}) || Match(tp, set, user, Spec{Argv: yes[0], Stdin: []byte("x")}) ||
		Match(tp, set, user, Spec{Argv: yes[0], Cwd: "/"}) {
		t.Fatal("matched outside its targets, users, env, stdin or cwd")
	}
	name := api.ExecTemplate{ID: strings.Repeat("d", 32), Name: "logs", Targets: tp.Targets, Users: tp.Users, Argv: []string{"journalctl", "-u", "{unit}", "--since=-{h}h", "{{literal}}"},
		Params: []api.ExecParam{{Name: "h", Type: "int", Min: i64(1), Max: i64(48)}, {Name: "unit", Type: "name", MaxLen: 64}}, Approval: ApprovalTap, MaxPerHour: 10}
	if err := ValidateTemplate(name); err != nil {
		t.Fatal(err)
	}
	if !MatchWords(name, []string{"journalctl", "-u", "nginx", "--since=-2h", "{literal}"}) || MatchWords(name, []string{"journalctl", "-u", "-nginx", "--since=-2h", "{literal}"}) {
		t.Fatal("name parameter")
	}
	p := api.ExecTemplate{ID: strings.Repeat("e", 32), Name: "tail", Targets: tp.Targets, Users: tp.Users, Argv: []string{"tail", "{file}"},
		Params: []api.ExecParam{{Name: "file", Type: "path", MaxLen: 200, Prefixes: []string{"/var/log/"}}}, Approval: ApprovalAuto, MaxPerHour: 10}
	if err := ValidateTemplate(p); err != nil {
		t.Fatal(err)
	}
	if !MatchWords(p, []string{"tail", "/var/log/syslog"}) || MatchWords(p, []string{"tail", "/var/log/../../etc/shadow"}) || MatchWords(p, []string{"tail", "/var/logx"}) {
		t.Fatal("path parameter")
	}
	broken := map[string]func(*api.ExecTemplate){
		"auto shell":    func(t *api.ExecTemplate) { t.Argv[0] = "bash" },
		"auto sudo":     func(t *api.ExecTemplate) { t.Argv[0] = "/usr/bin/sudo" },
		"param argv0":   func(t *api.ExecTemplate) { t.Argv[0] = "{unit}" },
		"root":          func(t *api.ExecTemplate) { t.Users = []string{"root"} },
		"unused param":  func(t *api.ExecTemplate) { t.Argv[3] = "--lines=5" },
		"used twice":    func(t *api.ExecTemplate) { t.Argv[2] = "{unit}" },
		"unknown param": func(t *api.ExecTemplate) { t.Argv[2] = "{other}" },
		"two in a word": func(t *api.ExecTemplate) { t.Argv[3] = "{lines}{unit}"; t.Argv[4] = "x" },
		"lone brace":    func(t *api.ExecTemplate) { t.Argv[2] = "a}" },
		"unsorted":      func(t *api.ExecTemplate) { t.Params[0], t.Params[1] = t.Params[1], t.Params[0] },
		"int extra":     func(t *api.ExecTemplate) { t.Params[0].MaxLen = 3 },
		"bad approval":  func(t *api.ExecTemplate) { t.Approval = "always" },
		"cap":           func(t *api.ExecTemplate) { t.MaxPerHour = 0 },
		"targets":       func(t *api.ExecTemplate) { t.Targets = nil },
	}
	for name, f := range broken {
		x := testTemplate()
		x.Argv = append([]string{}, x.Argv...)
		x.Params = append([]api.ExecParam{}, x.Params...)
		f(&x)
		if err := ValidateTemplate(x); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

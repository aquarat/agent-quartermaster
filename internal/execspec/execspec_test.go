package execspec

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"slices"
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
}

// The classifier looks at every word, case-folded, and every flag is high tier.
func TestClassifier(t *testing.T) {
	ordinary := [][]string{
		{"systemctl", "status", "--no-pager", "nginx.service"},
		{"journalctl", "-u", "nginx.service", "--since=-2h"},
		{"df", "-h"},
		{"find", "/var/log", "-name", "*.gz"},
		{"cat", "/etc/os-release"},
		{"ls", "/srv/app"},
		// Plain arguments that equal a program name are not command positions.
		{"systemctl", "status", "info"},
		{"journalctl", "-u", "time"},
		{"ls", "bash"},
		{"grep", "-e", "sudo", "/etc/group"},
		{"systemctl", "status", "exec", "at.service", "Sh"},
		{"frobnicate", "run bash now"},
	}
	for _, a := range ordinary {
		if f := Flags("alice", false, a, nil, false); len(f) != 0 {
			t.Errorf("%q: %v", a, f)
		}
	}
	high := map[string][]string{
		"env":            {"env", "FOO=1", "id"},
		"nice bash":      {"nice", "-n", "5", "bash", "-c", "id"},
		"timeout":        {"timeout", "5", "id"},
		"nohup":          {"/usr/bin/nohup", "id"},
		"stdbuf":         {"stdbuf", "-o0", "id"},
		"chroot":         {"chroot", "/", "id"},
		"setsid":         {"setsid", "id"},
		"doas":           {"doas", "id"},
		"docker exec":    {"docker", "exec", "c", "id"},
		"podman run":     {"podman", "run", "img"},
		"kubectl exec":   {"kubectl", "exec", "pod", "--", "id"},
		"find -exec":     {"find", "/", "-exec", "id", ";"},
		"find -delete":   {"find", "/tmp/x", "-delete"},
		"xargs":          {"xargs", "id"},
		"ssh":            {"ssh", "other", "id"},
		"git -c":         {"git", "-c", "core.sshCommand=id", "fetch"},
		"awk system":     {"awk", "BEGIN{system(\"id\")}"},
		"sed e":          {"sed", "-n", "1e id", "/etc/hosts"},
		"tar to-command": {"tar", "--to-command=id", "-xf", "a.tar"},
		"rsync -e":       {"rsync", "-e", "id", "a", "b:"},
		"crontab":        {"crontab", "-l"},
		"at":             {"at", "now"},
		"systemd-run":    {"systemd-run", "--user", "id"},
		"upper case":     {"/usr/bin/BASH", "-c", "id"},
		"pypy":           {"pypy3.10", "-c", "1"},
		"ash":            {"ash"},
		"busybox":        {"busybox", "sh"},
		"toybox":         {"toybox", "sh"},
		"vim":            {"vim", "-c", ":!id"},
		"less":           {"less", "/etc/hosts"},
		"sqlite3":        {"sqlite3", "x.db", ".shell id"},
		"psql":           {"psql", "-c", "\\! id"},
		"perl5.36":       {"perl5.36", "-e", "1"},
		"loader":         {"/lib64/ld-linux-x86-64.so.2", "/bin/id"},
		"sudo later":     {"/usr/bin/env", "sudo", "id"},
		"option value":   {"frobnicate", "--to-command=/bin/sh"},
		"command value":  {"frobnicate", "-o", "ProxyCommand=nc -x p %h %p"},
		"-oProxyCmd":     {"frobnicate", "-oProxyCommand=cat"},
		"option + word":  {"frobnicate", "--exec", "cat"},
		"git-like conf":  {"frobnicate", "-c", "core.pager=cat", "log"},
		"git alias":      {"frobnicate", "-c", "alias.x=!id"},
		"after wrapper":  {"/usr/bin/nice", "-n", "5", "cat"},
		"wrapper sudo":   {"env", "A=1", "sudo", "cat"},
		"slash path":     {"frobnicate", "/bin/bash"},
		"rsync -e ssh":   {"rsync", "-e", "ssh -i k", "a", "b:"},
		"root":           nil,
	}
	for name, a := range high {
		user := "alice"
		if a == nil {
			a, user = []string{"id"}, "root"
		}
		if f := Flags(user, false, a, nil, false); !High(f) {
			t.Errorf("%s: %q not high (%v)", name, a, f)
		}
	}
	if f := Flags("alice", false, []string{"tee", "/home/alice/.bashrc"}, nil, true); !slices.Contains(f, FlagStdinWrite) {
		t.Errorf("tee with stdin: %v", f)
	}
	if f := Flags("alice", false, []string{"cp", "/dev/stdin", "/tmp/x"}, nil, true); !slices.Contains(f, FlagStdinWrite) {
		t.Errorf("cp /dev/stdin: %v", f)
	}
	if f := Flags("alice", false, []string{"wc", "-l"}, nil, true); len(f) != 0 {
		t.Errorf("wc with stdin: %v", f)
	}
	if f := Flags("alice", false, []string{"id"}, []string{"NO_COLOR=1", "COLUMNS=80"}, false); len(f) != 0 {
		t.Errorf("harmless env: %v", f)
	}
	if f := Flags("alice", false, []string{"id"}, []string{"APP_MODE=x"}, false); FlagText(f) != "env" {
		t.Errorf("other env: %v", f)
	}
	if got := FlagText(Flags("root", true, []string{"sudo", "bash"}, []string{"APP_X=1"}, true)); got != "env,high-risk-target,interpreter,privilege,root" {
		t.Fatal(got)
	}
	if !High([]string{FlagIndirect}) || High([]string{}) || High([]string{""}) {
		t.Fatal("tiers")
	}
}

// A wrapper the lists do not name must not give what follows it the ordinary tier: after a
// first word that is in no list, every later word is a command position. The wrappers the
// lists do name are flagged by their own name.
func TestClassifierUnknownFirstWord(t *testing.T) {
	high := map[string][]string{
		"shell":                {"frobnicate", "sh", "-c", "id"},
		"shell after options":  {"frobnicate", "--limit=3", "-v", "bash", "-c", "id"},
		"shell by path":        {"/opt/tools/frobnicate", "x", "/bin/dash", "-c", "id"},
		"interpreter":          {"frobnicate", "python3", "-c", "1"},
		"interpreter version":  {"frobnicate", "perl5.36", "-e", "1"},
		"editor":               {"frobnicate", "vim", "-c", ":!id"},
		"privilege tool":       {"frobnicate", "sudo", "id"},
		"listed wrapper":       {"frobnicate", "env", "A=1", "id"},
		"upper case":           {"frobnicate", "BASH", "-c", "id"},
		"option value":         {"frobnicate", "--interp=python3", "x"},
		"option command line":  {"frobnicate", "--do=sh -c id"},
		"abbreviated option":   {"sort", "--compress-prog=sh", "x"},
		"two unknown":          {"frobnicate", "twiddle", "sh", "-c", "id"},
		"setarch":              {"setarch", "-R", "true"},
		"setarch link":         {"linux64", "true"},
		"prlimit":              {"prlimit", "--nofile=1024", "true"},
		"runcon":               {"runcon", "unconfined_t", "true"},
		"logsave":              {"logsave", "out", "true"},
		"systemd-inhibit":      {"systemd-inhibit", "true"},
		"systemd-cat":          {"systemd-cat", "true"},
		"dbus-run-session":     {"dbus-run-session", "true"},
		"split":                {"split", "--filter=true", "f"},
		"sort compress":        {"sort", "--compress-program", "true", "f"},
		"install strip":        {"install", "-s", "--strip-program=true", "a", "b"},
		"wget askpass":         {"wget", "--use-askpass=true", "http://example.com/"},
		"dbus-daemon":          {"frobnicate", "--dbus-daemon", "true"},
		"wrapper, plain after": {"chronic", "ls"},
	}
	for name, a := range high {
		if f := Flags("alice", false, a, nil, false); !High(f) {
			t.Errorf("%s: %q not high (%v)", name, a, f)
		}
	}
	if got := FlagText(Flags("alice", false, []string{"frobnicate", "sh", "-c", "id"}, nil, false)); got != "interpreter" {
		t.Errorf("an unknown first word before a shell: %q", got)
	}
	// A first word the lists know to take plain arguments leaves them plain, and so does an
	// unknown one before words that name no listed program.
	ordinary := [][]string{
		{"systemctl", "status", "mysql", "--no-pager"},
		{"journalctl", "-u", "node", "-e", "-n", "100"},
		{"grep", "sudo", "/var/log/auth.log"},
		{"grep", "-c", "bash", "/etc/shells"},
		{"pgrep", "-a", "python3"},
		{"pidof", "node"},
		{"which", "bash", "zsh"},
		{"id", "git"},
		{"getent", "group", "docker", "sudo"},
		{"ufw", "allow", "ssh"},
		{"kill", "-HUP", "1234"},
		{"/usr/bin/ls", "env"},
		{"frobnicate", "status", "nginx"},
		{"frobnicate", "--mode=fast", "--name=web", "restart"},
		{"/srv/app/bin/manage", "migrate", "--noinput"},
		{"nginx", "-t"},
		{"sort", "-k", "2", "data.txt"},
	}
	for _, a := range ordinary {
		if f := Flags("alice", false, a, nil, false); len(f) != 0 {
			t.Errorf("%q: %v", a, f)
		}
	}
	// Every listed wrapper is flagged by its own name, and no plain program is flagged.
	for _, w := range classify.Wrappers {
		if !listed(w) || !High(Flags("alice", false, []string{w, "true"}, nil, false)) {
			t.Errorf("wrapper %q is not flagged by its own name", w)
		}
	}
	for _, p := range classify.Plain {
		if listed(p) || UnknownProgram(p) || len(Flags("alice", false, []string{p, "bash", "sudo", "env"}, nil, false)) != 0 {
			t.Errorf("plain program %q", p)
		}
	}
	if !UnknownProgram("/opt/x/frobnicate") || UnknownProgram("/usr/bin/LS") || UnknownProgram("bash") || !ListedProgram("/bin/Bash") || ListedProgram("ls") {
		t.Error("UnknownProgram or ListedProgram")
	}
	// The program a first word resolves to on the target is classified by its own name; the
	// rule for an unknown first word stays with the command as it was asked.
	if f := ResolvedFlags("alice", false, []string{"/usr/bin/coreutils", "bash"}, nil, false); len(f) != 0 {
		t.Errorf("a known program that resolves to another name: %v", f)
	}
	if got := FlagText(ResolvedFlags("alice", false, []string{"/usr/bin/dash", "-c", "id"}, nil, false)); got != "interpreter" {
		t.Errorf("resolves to a shell: %q", got)
	}
	if got := FlagText(ResolvedFlags("alice", false, []string{"/usr/bin/env", "sh"}, nil, false)); got != "indirect,interpreter" {
		t.Errorf("resolves to a wrapper: %q", got)
	}
	if got := FlagText(ResolvedFlags("alice", false, []string{"/usr/bin/find", "/tmp", "-delete"}, nil, false)); got != "indirect" {
		t.Errorf("resolves to find: %q", got)
	}
}

// vectorCommands are the commands of the shared classifier vectors: every rule of Flags, the
// plain arguments it must leave alone, and the rule for a first word the lists do not know.
var vectorCommands = [][]string{
	{"systemctl", "status", "--no-pager", "nginx.service"}, {"journalctl", "-u", "nginx.service", "--since=-2h"}, {"df", "-h"},
	{"find", "/var/log", "-name", "*.gz"}, {"cat", "/etc/os-release"}, {"ls", "/srv/app"}, {"systemctl", "status", "info"},
	{"journalctl", "-u", "time"}, {"ls", "bash"}, {"grep", "-e", "sudo", "/etc/group"}, {"systemctl", "status", "exec", "at.service", "Sh"},
	{"frobnicate", "run bash now"}, {"env", "FOO=1", "id"}, {"nice", "-n", "5", "bash", "-c", "id"}, {"timeout", "5", "id"},
	{"/usr/bin/nohup", "id"}, {"chroot", "/", "id"}, {"doas", "id"}, {"docker", "exec", "c", "id"}, {"kubectl", "exec", "pod", "--", "id"},
	{"find", "/", "-exec", "id", ";"}, {"find", "/tmp/x", "-delete"}, {"xargs", "id"}, {"ssh", "other", "id"},
	{"git", "-c", "core.sshCommand=id", "fetch"}, {"git", "log", "--author", "bash"}, {"awk", "BEGIN{system(\"id\")}"},
	{"tar", "--to-command=id", "-xf", "a.tar"}, {"rsync", "-e", "ssh -i k", "a", "b:"}, {"crontab", "-l"}, {"systemd-run", "--user", "id"},
	{"/usr/bin/BASH", "-c", "id"}, {"pypy3.10", "-c", "1"}, {"busybox", "sh"}, {"vim", "-c", ":!id"}, {"less", "/etc/hosts"},
	{"perl5.36", "-e", "1"}, {"/lib64/ld-linux-x86-64.so.2", "/bin/id"}, {"/usr/bin/env", "sudo", "id"},
	{"frobnicate", "--to-command=/bin/sh"}, {"frobnicate", "-o", "ProxyCommand=nc -x p %h %p"}, {"frobnicate", "-oProxyCommand=cat"},
	{"frobnicate", "--exec", "cat"}, {"frobnicate", "-c", "core.pager=cat", "log"}, {"frobnicate", "-c", "alias.x=!id"},
	{"frobnicate", "/bin/bash"}, {"frobnicate", "/usr/bin/sudo"}, {"tee", "/home/alice/.bashrc"}, {"cp", "/dev/stdin", "/tmp/x"}, {"wc", "-l"}, {"id"},
	// A first word the lists do not know.
	{"frobnicate", "sh", "-c", "id"}, {"frobnicate", "--limit=3", "-v", "bash", "-c", "id"}, {"/opt/tools/frobnicate", "x", "/bin/dash", "-c", "id"},
	{"frobnicate", "python3", "-c", "1"}, {"frobnicate", "perl5.36", "-e", "1"}, {"frobnicate", "vim", "-c", ":!id"}, {"frobnicate", "sudo", "id"},
	{"frobnicate", "env", "A=1", "id"}, {"frobnicate", "BASH", "-c", "id"}, {"frobnicate", "--interp=python3", "x"}, {"frobnicate", "--do=sh -c id"},
	{"frobnicate", "--name=web", "x=sh"}, {"frobnicate", "twiddle", "sh", "-c", "id"}, {"frobnicate", "status", "nginx"},
	{"frobnicate", "--mode=fast", "--name=web", "restart"}, {"frobnicate", "tee"}, {"/srv/app/bin/manage", "migrate", "--noinput"}, {"nginx", "-t"},
	{"sort", "-k", "2", "data.txt"}, {"sort", "--compress-prog=sh", "x"}, {"sort", "--compress-program", "true", "f"}, {"ip", "netns", "exec", "blue", "sh"},
	// Programs the lists know to take plain arguments.
	{"systemctl", "status", "mysql", "--no-pager"}, {"journalctl", "-u", "node", "-e", "-n", "100"}, {"grep", "sudo", "/var/log/auth.log"},
	{"grep", "-c", "bash", "/etc/shells"}, {"pgrep", "-a", "python3"}, {"pidof", "node"}, {"which", "bash", "zsh"}, {"id", "git"},
	{"getent", "group", "docker", "sudo"}, {"ufw", "allow", "ssh"}, {"kill", "-HUP", "1234"}, {"/usr/bin/LS", "env"}, {"curl", "-sS", "http://localhost:8080/sh"},
	// Wrappers and options that take a command.
	{"setarch", "-R", "true"}, {"linux64", "true"}, {"x86_64", "true"}, {"prlimit", "--nofile=1024", "true"}, {"runcon", "unconfined_t", "true"},
	{"logsave", "out", "true"}, {"systemd-inhibit", "true"}, {"systemd-cat", "true"}, {"dbus-run-session", "true"}, {"chronic", "ls"},
	{"split", "--filter=true", "f"}, {"split", "-l", "1000", "big.csv"}, {"install", "-s", "--strip-program=true", "a", "b"},
	{"wget", "--use-askpass=true", "http://example.com/"}, {"frobnicate", "--dbus-daemon", "true"},
	// Interpreters, shells and editors under their packaged names, and names that look alike.
	{"vim.basic", "-c", ":!id"}, {"vim.tiny"}, {"emacs-nox", "--batch"}, {"emacs-29.1", "--batch"}, {"nano-tiny", "x"}, {"rnano", "x"},
	{"bash-static", "-c", "id"}, {"zsh-5.9", "-c", "id"}, {"busybox.static", "sh"}, {"python3.11-dbg", "-c", "1"},
	{"perl5.36-x86_64-linux-gnu", "-e", "1"}, {"gawk-5.2.1", "1"}, {"hush", "-c", "id"}, {"zless", "/var/log/syslog.1.gz"}, {"lftp", "-c", "x"},
	{"java", "-jar", "x.jar"}, {"git-shell", "-c", "x"}, {"sha256sum", "x"}, {"ssh-static-check", "x"}, {"dashboard", "x"}, {"cat", "id_ed25519.pub"},
}

// TestFlagVectors keeps test/vectors/execflags.json (the page's test input: web/test/exec.test.ts)
// in step with Flags. AQMAS_UPDATE_VECTORS=1 rewrites it.
func TestFlagVectors(t *testing.T) {
	const path = "../../test/vectors/execflags.json"
	type vector struct {
		User     string   `json:"user"`
		HighRisk bool     `json:"high_risk"`
		Argv     []string `json:"argv"`
		Env      []string `json:"env"`
		Stdin    bool     `json:"stdin"`
		Flags    []string `json:"flags"`
	}
	var want []vector
	add := func(user string, highRisk bool, argv, env []string, stdin bool) {
		want = append(want, vector{user, highRisk, argv, env, stdin, Flags(user, highRisk, argv, env, stdin)})
	}
	for _, a := range vectorCommands {
		add("alice", false, a, []string{}, false)
		add("alice", false, a, []string{}, true)
	}
	add("root", true, []string{"sudo", "bash"}, []string{"APP_X=1"}, true)
	add("root", false, []string{"id"}, []string{}, false)
	add("alice", true, []string{"id"}, []string{"NO_COLOR=1", "COLUMNS=80"}, false)
	add("alice", false, []string{"frobnicate", "status"}, []string{"APP_MODE=x"}, false)
	if os.Getenv("AQMAS_UPDATE_VECTORS") != "" {
		out, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	var got []vector
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got) != len(want) {
		t.Fatal("test/vectors/execflags.json is missing or stale: run with AQMAS_UPDATE_VECTORS=1", err)
	}
	for i := range want {
		if got[i].User != want[i].User || got[i].HighRisk != want[i].HighRisk || got[i].Stdin != want[i].Stdin ||
			!slices.Equal(got[i].Argv, want[i].Argv) || !slices.Equal(got[i].Env, want[i].Env) || !slices.Equal(got[i].Flags, want[i].Flags) {
			t.Fatalf("test/vectors/execflags.json is stale at %q: run with AQMAS_UPDATE_VECTORS=1", want[i].Argv)
		}
	}
	if len(want) < 200 {
		t.Fatalf("only %d vectors", len(want))
	}
}

func TestEnvNames(t *testing.T) {
	for _, n := range []string{"APP_MODE", "NO_COLOR", "SYSTEMD_COLORS", "COLUMNS", "LINES", "DEPLOY_TARGET", "RELEASE"} {
		if !ValidEnvName(n) {
			t.Errorf("%s refused", n)
		}
	}
	for _, n := range []string{"PATH", "LD_PRELOAD", "LESSOPEN", "PAGER", "MANPAGER", "SYSTEMD_PAGER", "SYSTEMD_EDITOR", "VISUAL", "EDITOR", "SUDO_EDITOR",
		"SUDO_ASKPASS", "OPENSSL_CONF", "KUBECONFIG", "DOCKER_HOST", "MAKEFLAGS", "CURL_HOME", "WGETRC", "PSQLRC", "LOCPATH", "NLSPATH",
		"GLIBC_TUNABLES", "HOSTALIASES", "CLASSPATH", "HTTPS_PROXY", "APP_PROXY", "GIT_SSH_COMMAND", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT",
		"NODE_OPTIONS", "BASH_ENV", "ENV", "LC_ALL", "LANG", "TZ", "APP_PATH", "APP_CONFIG", "APP_HOOK", "app_x", "1X"} {
		if ValidEnvName(n) {
			t.Errorf("%s accepted", n)
		}
	}
}

// The page classifies with the same data: its copy must be byte-identical.
func TestClassifyCopy(t *testing.T) {
	web, err := os.ReadFile("../../web/src/execclassify.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(web, classifyJSON) {
		t.Fatal("web/src/execclassify.json differs from internal/execspec/classify.json")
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
	tk := Ticket{V: 1, Grant: "g1", Target: "web-1", User: "alice", Tier: TierOrdinary, Argv: []string{"printf", "%s|", "a b"}, Env: []string{"NO_COLOR=1"},
		StdinBytes: 3, StdinSHA256: StdinSHA256([]byte("abc")), NotAfter: 1700000000, Nonce: NewNonce()}
	tok, err := SignTicket(tk, ca)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseTicket(tok, ca.PublicKey())
	if err != nil || got.Argv[2] != "a b" || got.StdinSHA256 != tk.StdinSHA256 || got.Tier != TierOrdinary {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := ParseTicket(tok, testSigner(t).PublicKey()); err == nil {
		t.Fatal("another key verified the ticket")
	}
	p, s, _ := strings.Cut(tok, ".")
	if _, err := ParseTicket(p+"A."+s, ca.PublicKey()); err == nil {
		t.Fatal("changed payload accepted")
	}
	lowered := tk
	lowered.Argv = []string{"bash", "-c", "id"}
	if tl, _ := SignTicket(lowered, ca); tl != "" {
		if _, err := ParseTicket(tl, ca.PublicKey()); err == nil {
			t.Fatal("an ordinary-tier ticket for a shell")
		}
	}
	// The same key signing an SSH certificate does not produce a ticket signature and vice versa.
	sig, _ := ca.Sign(rand.Reader, []byte(p))
	if err := ca.PublicKey().Verify(append([]byte(TicketDomain), []byte(p)...), sig); err == nil {
		t.Fatal("domain separation")
	}
	fc, err := ForceCommand(Helper{Path: "/usr/local/bin/aqmas", CAFile: "/etc/ssh/aqmas_user_ca.pub", UserOwned: true}, "web-1", tok)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(fc, "'\"$`\\;&|<>*?[]{}()~!#\n") {
		t.Fatalf("forced command needs quoting: %s", fc)
	}
	h, target, tok2, err := ParseForceCommand(fc)
	if err != nil || tok2 != tok || target != "web-1" || h.CAFile != "/etc/ssh/aqmas_user_ca.pub" || h.Path != "/usr/local/bin/aqmas" || !h.UserOwned {
		t.Fatal(err, h)
	}
	for _, bad := range []Helper{{Path: "~/aqmas"}, {Path: "a b"}, {Path: "-x"}, {Path: "../aqmas"}, {Path: "x", CAFile: "$HOME/ca"}} {
		if _, err := ForceCommand(bad, "web-1", tok); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := ForceCommand(Helper{Path: "/usr/local/bin/aqmas"}, "Web 1", tok); err == nil {
		t.Error("bad target accepted")
	}
	big := Spec{Argv: []string{"printf", strings.Repeat("x", 1000)}, Env: []string{}}
	for i := 0; i < MaxEnv; i++ {
		big.Env = append(big.Env, fmt.Sprintf("APP_%02d=%s", i, strings.Repeat("y", 1000)))
	}
	if n := TicketSizeFor("web-1", "alice", big); n <= MaxTicketBytes/2 {
		t.Fatalf("size estimate %d", n)
	}
	tk.Env = big.Env
	tk.Argv = big.Argv
	tk.Tier = TierHigh
	tok3, err := SignTicket(tk, ca)
	if err != nil || len(tok3) > TicketSizeFor("web-1", "alice", big) {
		t.Fatalf("the estimate is not an upper bound: %d > %d (%v)", len(tok3), TicketSizeFor("web-1", "alice", big), err)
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
		"auto later":    func(t *api.ExecTemplate) { t.Argv[0], t.Argv[1] = "timeout", "bash" },
		"auto enum":     func(t *api.ExecTemplate) { t.Params[1].Values = []string{"nginx.service", "/bin/bash"} },
		"auto prefix":   func(t *api.ExecTemplate) { t.Argv[3] = "--exec=xargs{n}" },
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
		"enum command":  func(t *api.ExecTemplate) { t.Argv[2] = "--exec"; t.Argv[3] = "--lines={lines}" },
	}
	// An enum value that merely equals a program name, in a plain argument position, is fine.
	plain := testTemplate()
	plain.Params = append([]api.ExecParam{}, plain.Params...)
	plain.Params[1].Values = []string{"nginx.service", "bash", "time"}
	if err := ValidateTemplate(plain); err != nil {
		t.Errorf("plain enum values: %v", err)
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
	// After a program the lists do not know, a word or enum value that names a listed program
	// is a command position: such a template can only be a tap template.
	unknown := testTemplate()
	unknown.Argv = []string{"frobnicate", "restart", "--lines={lines}", "{unit}"}
	unknown.Params = append([]api.ExecParam{}, unknown.Params...)
	if err := ValidateTemplate(unknown); err != nil {
		t.Errorf("an unknown program with plain words: %v", err)
	}
	unknown.Params[1].Values = []string{"api", "node"}
	if err := ValidateTemplate(unknown); err == nil {
		t.Error("an auto template whose enum value names an interpreter after an unknown program")
	}
	// A list stored under older lists stays readable as the list a change replaces; as a new
	// list it is refused until the template is a tap template.
	if err := ValidateStoredTemplates([]api.ExecTemplate{unknown}); err != nil {
		t.Errorf("stored list: %v", err)
	}
	if err := ValidateTemplates([]api.ExecTemplate{unknown}); err == nil {
		t.Error("new list with a flagged auto template")
	}
	unknown.Approval = ApprovalTap
	if err := ValidateTemplates([]api.ExecTemplate{unknown}); err != nil {
		t.Errorf("as a tap template: %v", err)
	}
	unknown.Users = []string{"root"}
	if err := ValidateStoredTemplates([]api.ExecTemplate{unknown}); err == nil {
		t.Error("a stored list is still checked for everything else")
	}
}

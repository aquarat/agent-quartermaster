package client

import (
	"strings"
	"testing"
)

func TestParseForgejoRemote(t *testing.T) {
	hosts := []string{"forge-ssh", "fj.example"}
	for in, want := range map[string]string{
		"ssh://git@forge-ssh:2222/aquarat/Web.git":      "aquarat/web",
		"ssh://git@Forge-SSH:2222/aquarat/web":          "aquarat/web",
		"git@forge-ssh:aquarat/web.git":                 "aquarat/web",
		"https://fj.example/aquarat/web.git":            "aquarat/web",
		"https://user@fj.example:443/aquarat/web/":      "aquarat/web",
		"https://fj.example/prefix/aquarat/web.git":     "aquarat/web",
		"https://github.com/aquarat/web.git":            "",
		"git@github.com:aquarat/web.git":                "",
		"ssh://git@forge-ssh:2222/web":                  "",
		"file:///srv/aquarat/web":                       "",
		"ftp://fj.example/aquarat/web":                  "",
		"https://fj.example/aquarat/..":                 "",
		"ssh://git@forge-ssh:2222/aquarat/web.git.wiki": "",
	} {
		if got := ParseForgejoRemote(in, hosts); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestFJRepoOfPath(t *testing.T) {
	for in, want := range map[string]string{
		"/repos/aquarat/web/issues": "aquarat/web",
		"/repos/Aquarat/Web":        "aquarat/web",
		"/repos/aquarat":            "",
		"/user/repos":               "",
		"/repos/aquarat/%2e%2e/x":   "",
		"/repos/a%2Fb/web/issues":   "",
		"/repositories/12/issues":   "",
	} {
		if got := fjRepoOfPath(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestSanitizeText(t *testing.T) {
	in := "line one\n\tindented\r\nbell\a esc\x1b[31m bidi‮ end"
	got := sanitizeText(in)
	if strings.ContainsAny(got, "\a\x1b‮\r") || !strings.Contains(got, "\n\tindented\n") {
		t.Fatalf("%q", got)
	}
	if sanitizeLine("a\nb") != "a b" {
		t.Fatal("sanitizeLine")
	}
}

func TestFJCallErrorText(t *testing.T) {
	e := &FJCallError{Status: 403, Code: "no_grant", Needs: "--repo aquarat/other", Msg: "aqmas no_grant: the grant does not cover this call"}
	if got := e.Error(); !strings.Contains(got, "aqmas (no_grant) answered 403") || !strings.Contains(got, "ask again with --repo aquarat/other") {
		t.Fatal(got)
	}
	if got := (&FJCallError{Status: 404, Msg: "not found"}).Error(); got != "Forgejo answered 404: not found" {
		t.Fatal(got)
	}
}

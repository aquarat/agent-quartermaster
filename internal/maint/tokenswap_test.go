package maint

import (
	"context"
	"os"
	"strings"
	"testing"
)

// A run that ended after its switch but before it removed the previous tokens leaves their
// ".old" copies. A later run that fails before its own switch must not put them back.
func TestEnableUpdatesStaleTokenCopies(t *testing.T) {
	b := newLab(t)
	b.releases("0.3.0", "0.3.1")
	b.pinSources()
	b.write(0440, "current-second-token\n", "etc", "second-read-token")
	b.write(0440, "current-github-token\n", "etc", "github-read-token")
	b.write(0600, "stale-second-token\n", "etc", "second-read-token.old")
	b.write(0600, "", "etc", "github-read-token.old") // the mark for "there was no token"
	before := b.read("etc", "config.toml")
	// The release check fails: the installed broker is not the published binary.
	b.write(0755, b.read("aqmasd")+"# changed\n", "aqmasd")
	b.queue(b.sign(TaskUpdates, b.updatesParams(), map[string]string{"second_token": secretForge, "github_token": secretHub}))
	if err := b.runner().Run(context.Background()); err == nil || !strings.Contains(b.last(TaskUpdates).Message, "not the published") || b.read("etc", "config.toml") != before {
		t.Fatalf("unpublished binary accepted: %+v", b.last(TaskUpdates))
	}
	if got := b.read("etc", "second-read-token"); got != "current-second-token\n" {
		t.Errorf("the second source's token is now %q", got)
	}
	if got := b.read("etc", "github-read-token"); got != "current-github-token\n" {
		t.Errorf("the GitHub token is now %q", got)
	}
	for _, name := range []string{"second-read-token", "github-read-token", "forgejo-read-token"} {
		for _, suffix := range []string{".old", ".new"} {
			if _, err := os.Lstat(b.path("etc", name+suffix)); err == nil {
				t.Errorf("%s%s was left", name, suffix)
			}
		}
	}
}

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// diffLab is a source repository and the broker's bare copy of it, fetched as discover does.
type diffLab struct {
	t         *testing.T
	src, bare string
	env       []string
}

func newDiffLab(t *testing.T) *diffLab {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	d := &diffLab{t: t, src: filepath.Join(dir, "src"), bare: filepath.Join(dir, "update.git")}
	d.env = append(gitEnv("file", ""), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
	for _, p := range []string{d.src, d.bare} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	d.git(d.src, "init", "--quiet", "--initial-branch=main")
	d.git(d.bare, "init", "--bare", "--quiet")
	return d
}

func (d *diffLab) git(dir string, args ...string) string {
	d.t.Helper()
	out, err := gitOutput(context.Background(), dir, d.env, 1<<20, args...)
	if err != nil {
		d.t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(out)
}

// commit writes the listed files, removes the named ones, fetches the result into the bare
// copy and returns the new commit.
func (d *diffLab) commit(files map[string]string, remove ...string) string {
	d.t.Helper()
	for name, content := range files {
		p := filepath.Join(d.src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			d.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			d.t.Fatal(err)
		}
	}
	for _, name := range remove {
		if err := os.Remove(filepath.Join(d.src, name)); err != nil {
			d.t.Fatal(err)
		}
	}
	d.git(d.src, "add", "--all")
	d.git(d.src, "commit", "--quiet", "--message", "change")
	sha := d.git(d.src, "rev-parse", "HEAD")
	d.git(d.bare, "fetch", "--quiet", "--prune", "--no-tags", "--", d.src, "+refs/heads/main:refs/heads/main")
	return sha
}

func (d *diffLab) diff(from, to string) (string, string, []binaryChange, error) {
	return releaseDiff(func(limit int64, args ...string) (string, error) {
		return gitOutput(context.Background(), d.bare, d.env, limit, args...)
	}, from, to)
}

const png = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"

// Git calls a file with a NUL byte binary and leaves its content out of a patch, while a
// shell still runs such a script. The card's diff has the change of every such file as text,
// ahead of the others, and lists which side git takes for binary; only images stay out.
func TestReleaseDiffShowsFilesGitTakesForBinary(t *testing.T) {
	d := newDiffLab(t)
	from := d.commit(map[string]string{
		"internal/maint/updater.sh": "#!/bin/bash\necho one\n",
		"caf\u00e9 *.sh":            "#!/bin/sh\necho two\n",
		"notes.png":                 "an image by name only\n",
		"web/shot.png":              png,
		"docs/plain.md":             "plain\n",
		"old.bin":                   "\x00retired\n",
	})
	to := d.commit(map[string]string{
		"internal/maint/updater.sh": "#!/bin/bash\n: \x00\necho one\necho PLANTED\n",
		"caf\u00e9 *.sh":            "#!/bin/sh\n: \x00\necho two\necho ALSO\n",
		"notes.png":                 "\x00no longer text\n",
		"web/shot.png":              png + "more",
		"docs/plain.md":             "plain 2\n",
		"new.sh":                    "#!/bin/sh\n: \x00\necho ADDED\n",
	}, "old.bin")

	stat, patch, binary, err := d.diff(from, to)
	if err != nil {
		t.Fatal(err)
	}
	want := []binaryChange{
		{Path: `caf\u00e9 *.sh`, Was: "text", Now: "binary", Shown: true},
		{Path: "internal/maint/updater.sh", Was: "text", Now: "binary", Shown: true},
		{Path: "new.sh", Was: "absent", Now: "binary", Shown: true},
		{Path: "notes.png", Was: "text", Now: "binary", Shown: true},
		{Path: "old.bin", Was: "binary", Now: "absent", Shown: true},
		{Path: "web/shot.png", Was: "binary", Now: "binary", Shown: false},
	}
	if !reflect.DeepEqual(binary, want) {
		t.Fatalf("binary files:\n%+v\nwant\n%+v", binary, want)
	}
	// Every changed line of the scripts is in the patch, the NUL byte as an escape.
	for _, line := range []string{"\n+: \\x00\n", "\n+echo PLANTED\n", "\n+echo ALSO\n", "\n+echo ADDED\n", "\n+\\x00no longer text\n", "\n-an image by name only\n", "\n-\\x00retired\n", "\n+plain 2\n"} {
		if !strings.Contains(patch, line) {
			t.Errorf("patch lacks %q", line)
		}
	}
	if strings.Contains(patch, "\x00") || strings.Contains(stat, "\x00") {
		t.Error("a raw NUL byte reached the card")
	}
	// Each file once: the ones shown as text first, in the order of the list, then the rest.
	var heads []string
	for _, line := range strings.Split(patch, "\n") {
		if strings.HasPrefix(line, "diff --git ") {
			heads = append(heads, line)
		}
	}
	wantHeads := []string{
		`diff --git \"a/caf\\303\\251 *.sh\" \"b/caf\\303\\251 *.sh\"`,
		"diff --git a/internal/maint/updater.sh b/internal/maint/updater.sh",
		"diff --git a/new.sh b/new.sh",
		"diff --git a/notes.png b/notes.png",
		"diff --git a/old.bin b/old.bin",
		"diff --git a/docs/plain.md b/docs/plain.md",
		"diff --git a/web/shot.png b/web/shot.png",
	}
	if !reflect.DeepEqual(heads, wantHeads) {
		t.Fatalf("files of the patch:\n%s\nwant\n%s", strings.Join(heads, "\n"), strings.Join(wantHeads, "\n"))
	}
	// Only the image is left as git's one line; the stat keeps git's own classification.
	if got := strings.Count(patch, "\nBinary files "); got != 1 || !strings.Contains(patch, "\nBinary files a/web/shot.png and b/web/shot.png differ\n") {
		t.Errorf("%d files left without content:\n%s", got, patch)
	}
	if !strings.Contains(stat, "internal/maint/updater.sh | Bin 21 -> 38 bytes") {
		t.Errorf("stat:\n%s", stat)
	}

	// A release without such files is shown as before: one plain patch, nothing listed.
	next := d.commit(map[string]string{"docs/plain.md": "plain 3\n", "web/shot.png": png + "again"})
	_, patch, binary, err = d.diff(to, next)
	if err != nil {
		t.Fatal(err)
	}
	if want := []binaryChange{{Path: "web/shot.png", Was: "binary", Now: "binary"}}; !reflect.DeepEqual(binary, want) {
		t.Fatalf("binary files: %+v", binary)
	}
	if !strings.HasPrefix(patch, "diff --git a/docs/plain.md b/docs/plain.md\n") || !strings.Contains(patch, "\nBinary files a/web/shot.png and b/web/shot.png differ\n") {
		t.Fatalf("patch:\n%s", patch)
	}
	text := d.commit(map[string]string{"docs/plain.md": "plain 4\n"})
	if _, patch, binary, err = d.diff(next, text); err != nil || binary != nil || !strings.Contains(patch, "\n+plain 4\n") {
		t.Fatalf("text only: %v %+v\n%s", err, binary, patch)
	}
	// Such a file replaced by a link is listed once, and both halves of the change are text.
	if err := os.Remove(filepath.Join(d.src, "new.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("docs/plain.md", filepath.Join(d.src, "new.sh")); err != nil {
		t.Fatal(err)
	}
	link := d.commit(nil)
	_, patch, binary, err = d.diff(text, link)
	if err != nil {
		t.Fatal(err)
	}
	if want := []binaryChange{{Path: "new.sh", Was: "binary", Now: "text", Shown: true}}; !reflect.DeepEqual(binary, want) {
		t.Fatalf("binary files: %+v", binary)
	}
	if !strings.Contains(patch, "\n-echo ADDED\n") || !strings.Contains(patch, "\n+docs/plain.md\n") || strings.Contains(patch, "Binary files") {
		t.Fatalf("patch:\n%s", patch)
	}
}

// What cannot be shown in full blocks the candidate instead of being cut short.
func TestReleaseDiffLimits(t *testing.T) {
	d := newDiffLab(t)
	from := d.commit(map[string]string{"a.sh": "#!/bin/sh\n", "b.txt": "b\n"})
	// The part shown as text and the rest together stay under the patch limit.
	line := strings.Repeat("x", 99) + "\n"
	to := d.commit(map[string]string{"a.sh": "#!/bin/sh\n: \x00\n" + strings.Repeat(line, 25<<10), "b.txt": strings.Repeat(line, 25<<10)})
	if _, _, _, err := d.diff(from, to); err == nil || !strings.Contains(err.Error(), "cannot display complete diff") {
		t.Fatalf("a patch over the limit was accepted: %v", err)
	}
	// More such files than the card lists.
	many := map[string]string{"a.sh": "#!/bin/sh\n", "b.txt": "b\n"}
	for i := 0; i <= maxBinaryChanges; i++ {
		many["blob/"+strings.Repeat("n", i+1)] = "\x00\n"
	}
	next := d.commit(many)
	if _, _, _, err := d.diff(to, next); err == nil || !strings.Contains(err.Error(), "too many binary files") {
		t.Fatalf("an unbounded list was accepted: %v", err)
	}
}

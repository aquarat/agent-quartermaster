package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

var safeLeaf = regexp.MustCompile(`^[.A-Za-z0-9_-]{1,128}$`)

func validLeaf(n string) bool { return safeLeaf.MatchString(n) && n != "." && n != ".." }

// Walk the entire path on pinned descriptors. Shared sticky root-owned
// intermediate directories are permitted; the final directory is ours.
func trustedDir(path string, private bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("use a clean absolute trusted directory")
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(path[1:], "/")
	for i, p := range parts {
		n, err := unix.Openat(fd, p, dirFlags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = n
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return nil, err
		}
		final := i == len(parts)-1
		uid := int(st.Uid)
		if uid != os.Geteuid() && (uid != 0 || final) || st.Mode&0022 != 0 && (final || uid != 0 || st.Mode&unix.S_ISVTX == 0) || final && private && st.Mode&0077 != 0 {
			unix.Close(fd)
			return nil, errors.New("unsafe directory ownership or mode")
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}
func unlinkAt(d *os.File, name string) error { return unix.Unlinkat(int(d.Fd()), name, 0) }
func writeNewAt(d *os.File, name string, b []byte) error {
	if !validLeaf(name) {
		return errors.New("invalid checkout file name")
	}
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	_, err = f.Write(b)
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		_ = unlinkAt(d, name)
	}
	return err
}
func readRecord(d *os.File, name string) (r checkoutRecord, err error) {
	if !validLeaf(name) {
		return r, errors.New("invalid checkout index")
	}
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return r, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return r, errors.New("unsafe checkout index")
	}
	b, err := bounded(f, 16384)
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	if err != nil || !safeID(r.Grant) || !envset.ValidPath(r.Path) {
		return r, errors.New("invalid checkout index")
	}
	return r, nil
}
func ramRoot() (*os.File, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	dir, err := trustedDir(base, true)
	if err != nil {
		return nil, errors.New("checkout needs a verified private RAM-backed XDG_RUNTIME_DIR; use run")
	}
	defer dir.Close()
	if err = verifyRAM(dir); err != nil {
		return nil, err
	}
	fd := int(dir.Fd())
	if err = unix.Mkdirat(fd, "aqmas-env", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	root, err := trustedDir(filepath.Join(base, "aqmas-env"), true)
	if err != nil {
		return nil, err
	}
	if err = verifyRAM(root); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

// filePreflight checks a checkout's link can be made: a plain basename, not there yet, in
// the trusted working directory (or in dir, --file-dir, under the same rules). Without a
// name it checks the directory only.
func filePreflight(in, name string) error {
	if name != "" && !validLeaf(name) {
		return &UsageError{Msg: "--file takes a file name, not a path: the link is made in the current directory, so cd to the directory first (for example cd app && aqmas checkout ... --file .env)"}
	}
	root, err := ramRoot()
	if err != nil {
		return err
	}
	root.Close()
	cwd, err := linkDir(in)
	if err != nil {
		return err
	}
	dir, err := trustedDir(cwd, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	if name == "" {
		return nil
	}
	var st unix.Stat_t
	if err = unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.New("checkout path already exists or is inaccessible")
	}
	return nil
}
func lockedDir(d *os.File) error { return unix.Flock(int(d.Fd()), unix.LOCK_EX) }

// linkDir is where a checkout's link goes: dir (absolute, cleaned), or the working directory.
func linkDir(dir string) (string, error) {
	if dir == "" {
		return os.Getwd()
	}
	return filepath.Abs(dir)
}

func (e *Env) fileCheckout(slot, dir, name string, r checkoutRecord, values []envset.Entry, quote bool) error {
	r.Mode, r.Link = "file", name
	if _, err := e.grantFiles(slot, r, dir, values, quote, true); err != nil {
		return err
	}
	e.logf("checked out %s to %s until %s", r.Path, name, time.UnixMilli(r.Until).UTC().Format(time.RFC3339))
	return nil
}

// grant is a checkout's RAM grant directory, made by grantFiles.
type grant struct {
	// entries are what the program gets: the text values and, for each file, its
	// variable holding the file's path.
	entries  []envset.Entry
	slot     string
	r        checkoutRecord
	root, gd *os.File
}

// remove deletes a run's files and record (aqmas run --files, after the command).
func (g *grant) remove() error {
	defer g.root.Close()
	defer g.gd.Close()
	if err := lockedDir(g.root); err != nil {
		return err
	}
	return cleanupFile(g.root, g.slot, g.r)
}

// grantFiles writes a checkout's grant directory on the private RAM mount: for r.Mode
// "file" the .env (values) and its link in dir (or the working directory) named r.Link;
// for every file entry (0.19.0) its bytes under files/<file name>, mode 600, its variable
// holding that path. With hold a detached holder keeps the directory until the grant ends
// (checkout, checkout-shell); without, the caller holds the directory's lock while the
// command runs and calls remove (run).
func (e *Env) grantFiles(slot string, r checkoutRecord, dir string, values []envset.Entry, quote, hold bool) (*grant, error) {
	var files []envset.Entry
	paths := []envset.Entry{}
	for _, x := range values {
		if x.IsFile() {
			files = append(files, x)
		} else {
			paths = append(paths, x)
		}
	}
	root, err := ramRoot()
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			root.Close()
		}
	}()
	if err = lockedDir(root); err != nil {
		return nil, err
	}
	var wd *os.File
	if r.Mode == "file" {
		if r.CWD, err = linkDir(dir); err != nil {
			return nil, err
		}
		if wd, err = trustedDir(r.CWD, false); err != nil {
			return nil, err
		}
		defer wd.Close()
		var ws unix.Stat_t
		if err = unix.Fstat(int(wd.Fd()), &ws); err != nil {
			return nil, err
		}
		r.Dev, r.Ino = uint64(ws.Dev), uint64(ws.Ino)
	}
	var id [16]byte
	rand.Read(id[:])
	r.Base = "grant-" + hex.EncodeToString(id[:])
	r.Files = nil
	for _, f := range files {
		if !envset.ValidFileName(f.File) {
			return nil, errors.New("invalid file name in the release")
		}
		r.Files = append(r.Files, f.File)
		paths = append(paths, envset.Entry{Name: f.Name, Value: filepath.Join(root.Name(), r.Base, "files", f.File)})
	}
	slices.Sort(r.Files)
	slices.SortFunc(paths, func(a, b envset.Entry) int { return strings.Compare(a.Name, b.Name) })
	var body []byte
	if r.Mode == "file" {
		if body, err = envset.FileBytes(paths, quote); err != nil {
			return nil, err
		}
		defer clear(body)
	}
	if err = writeNewAt(root, slot, mustMetadata(r)); err != nil {
		return nil, fmt.Errorf("checkout already present or index unavailable: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = cleanupFile(root, slot, r)
		}
	}()
	if err = unix.Mkdirat(int(root.Fd()), r.Base, 0700); err != nil {
		return nil, err
	}
	gfd, err := unix.Openat(int(root.Fd()), r.Base, dirFlags, 0)
	if err != nil {
		return nil, err
	}
	gd := os.NewFile(uintptr(gfd), r.Base)
	defer func() {
		if !keep {
			gd.Close()
		}
	}()
	if err = verifyRAM(gd); err != nil {
		return nil, err
	}
	if err = unix.Flock(gfd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	if r.Mode == "file" {
		if err = writeNewAt(gd, "values", body); err != nil {
			return nil, err
		}
	}
	if len(files) > 0 {
		if err = writeFiles(gd, files); err != nil {
			return nil, err
		}
	}
	if r.Mode == "file" {
		if err = unix.Symlinkat(filepath.Join(root.Name(), r.Base, "values"), int(wd.Fd()), r.Link); err != nil {
			return nil, err
		}
	}
	g := &grant{entries: paths, slot: slot, r: r, root: root, gd: gd}
	if !hold {
		// The run keeps gd (its lock tells reap-checkouts the files are in use) and lets
		// other checkouts use the root again.
		if err = unix.Flock(int(root.Fd()), unix.LOCK_UN); err != nil {
			return nil, err
		}
		ok, keep = true, true
		return g, nil
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, "_env-holder", slot, r.Grant)
	ready, ack, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer ready.Close()
	defer ack.Close()
	cmd.ExtraFiles = []*os.File{gd, ack}
	cmd.Env = holderEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	ack.Close()
	_ = ready.SetReadDeadline(time.Now().Add(5 * time.Second))
	var signal [1]byte
	if _, err = io.ReadFull(ready, signal[:]); err != nil || signal[0] != 1 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New("checkout holder did not become ready")
	}
	_ = cmd.Process.Release()
	ok = true
	return g, nil
}

// holderEnv is the environment of a checkout's holder: what locates the configuration, the
// cache and the RAM directory (DefaultPaths, ramRoot), and nothing else. The holder lives as
// long as the checkout, detached from the command that started it; with that command's whole
// environment it would keep a copy of everything exported there, the values of an earlier
// checkout-shell among it, after the shell had unset them or ended.
func holderEnv() []string {
	env := []string{}
	for _, n := range []string{"HOME", "USER", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "AQMAS_CONFIG_DIR", "AQMAS_CACHE_DIR"} {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

// writeFiles writes file entries into gd's new files/ directory, each mode 600.
func writeFiles(gd *os.File, files []envset.Entry) error {
	if err := unix.Mkdirat(int(gd.Fd()), "files", 0700); err != nil {
		return err
	}
	fd, err := unix.Openat(int(gd.Fd()), "files", dirFlags, 0)
	if err != nil {
		return err
	}
	fdir := os.NewFile(uintptr(fd), "files")
	defer fdir.Close()
	for _, f := range files {
		b := []byte(f.Value)
		err := writeNewAt(fdir, f.File, b)
		clear(b)
		if err != nil {
			return err
		}
	}
	return nil
}

func validRecord(r checkoutRecord) bool {
	// A file checkout has its link; a shell checkout's or a run's record (0.19.0) exists
	// for its files only.
	mode := r.Mode == "file" && validLeaf(r.Link) || (r.Mode == "shell" || r.Mode == "process") && r.Link == "" && len(r.Files) > 0
	for _, f := range r.Files {
		if !envset.ValidFileName(f) {
			return false
		}
	}
	return mode && len(r.Base) == 38 && strings.HasPrefix(r.Base, "grant-") && validLeaf(r.Base) && envset.ValidPath(r.Path) && safeID(r.Grant)
}

// Remove plaintext first. A replacement file/link is never followed. Move
// the directory entry aside without replacement to check the exact inode
// being removed, rather than checking and then unlinking a mutable name.
func cleanupFile(root *os.File, slot string, r checkoutRecord) error {
	if !validRecord(r) {
		return errors.New("invalid file checkout record")
	}
	fd, err := unix.Openat(int(root.Fd()), r.Base, dirFlags, 0)
	if err == nil {
		err = unix.Unlinkat(fd, "values", 0)
		if errors.Is(err, unix.ENOENT) {
			err = nil
		}
		if err == nil {
			err = removeFiles(fd, r.Files)
		}
		unix.Close(fd)
		if err != nil {
			return err
		}
		err = unix.Unlinkat(int(root.Fd()), r.Base, unix.AT_REMOVEDIR)
	}
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	if r.Link == "" {
		return unlinkAt(root, slot)
	}
	if wd, err := trustedDir(r.CWD, false); err == nil {
		defer wd.Close()
		var st unix.Stat_t
		if unix.Fstat(int(wd.Fd()), &st) == nil && uint64(st.Dev) == r.Dev && uint64(st.Ino) == r.Ino {
			if err = removeOurLink(wd, r.Link, filepath.Join(root.Name(), r.Base, "values")); err != nil {
				return err
			}
		}
	}
	return unlinkAt(root, slot)
}

// removeFiles empties a grant directory's files/ and removes it: the stored files first
// (names), then anything else the command left there (an editor's or a tool's leftovers, so
// that one stray file cannot keep the secrets on the mount or block the reaper). Entries are
// unlinked, never followed; a directory a command made there is removed only if empty.
func removeFiles(gfd int, names []string) error {
	fd, err := unix.Openat(gfd, "files", dirFlags, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, n := range names {
		if err = unix.Unlinkat(fd, n, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			unix.Close(fd)
			return err
		}
	}
	d := os.NewFile(uintptr(fd), "files")
	rest, _ := d.Readdirnames(-1)
	for _, n := range rest {
		if unix.Unlinkat(fd, n, 0) != nil {
			_ = unix.Unlinkat(fd, n, unix.AT_REMOVEDIR)
		}
	}
	d.Close()
	return unix.Unlinkat(gfd, "files", unix.AT_REMOVEDIR)
}

// shellFilesCheckin removes a shell checkout's files (0.19.0), if it has any: only those of
// grant, the shell checkout being checked in.
func shellFilesCheckin(slot, path, grant string) error {
	root, err := ramRoot()
	if err != nil {
		return nil // no RAM directory: no files were written
	}
	defer root.Close()
	if err = lockedDir(root); err != nil {
		return err
	}
	r, err := readRecord(root, slot)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil || r.Path != path || r.Mode != "shell" {
		return errors.New("no matching shell checkout files")
	}
	if r.Grant != grant {
		return nil // another checkout's files: its holder removes them when its grant ends
	}
	return cleanupFile(root, slot, r)
}

// dropGrant removes a grant directory written with a holder (grantFiles with hold) when the
// checkout could not be completed; the holder finds its record gone and checks the grant in.
func dropGrant(slot string, r checkoutRecord) {
	root, err := ramRoot()
	if err != nil {
		return
	}
	defer root.Close()
	if lockedDir(root) != nil {
		return
	}
	if live, err := readRecord(root, slot); err == nil && live.Grant == r.Grant {
		_ = cleanupFile(root, slot, live)
	}
}

func (e *Env) fileCheckin(slot, path string) (r checkoutRecord, err error) {
	root, err := ramRoot()
	if err != nil {
		return r, err
	}
	defer root.Close()
	if err = lockedDir(root); err != nil {
		return r, err
	}
	r, err = readRecord(root, slot)
	if err != nil || r.Path != path || r.Mode != "file" {
		return r, errors.New("no matching file checkout")
	}
	return r, cleanupFile(root, slot, r)
}
func (e *Env) HoldEnv(ctx context.Context, slot, grant string) error {
	if !validLeaf(slot) || !strings.HasPrefix(slot, "env-") || !safeID(grant) {
		return errors.New("invalid holder invocation")
	}
	held := os.NewFile(3, "grant-dir")
	if held == nil {
		return errors.New("missing holder descriptor")
	}
	defer held.Close()
	root, err := ramRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	r, err := readRecord(root, slot)
	if err != nil || r.Grant != grant || !validRecord(r) {
		return errors.New("missing matching checkout")
	}
	var actual, want unix.Stat_t
	if unix.Fstat(3, &actual) != nil || unix.Fstatat(int(root.Fd()), r.Base, &want, unix.AT_SYMLINK_NOFOLLOW) != nil || actual.Dev != want.Dev || actual.Ino != want.Ino {
		return errors.New("invalid holder directory")
	}
	defer func() {
		if lockedDir(root) == nil {
			if live, err := readRecord(root, slot); err == nil && live.Grant == grant {
				_ = cleanupFile(root, slot, live)
			}
		}
	}()
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	ack := os.NewFile(4, "holder-ready")
	if ack == nil {
		return errors.New("no holder handshake")
	}
	_, err = ack.Write([]byte{1})
	ack.Close()
	if err != nil {
		return errors.New("holder parent disconnected")
	}
	deadline := time.Now().Add(time.Until(time.UnixMilli(r.Until)))
	for {
		if time.Until(deadline) <= 0 {
			break
		}
		poll, cancel := context.WithTimeout(ctx, min(time.Until(deadline), 3*time.Second))
		var status envset.Release
		err = c.do(poll, "GET", "/v2/env/grants/"+grant, nil, &status)
		cancel()
		if err != nil || status.Status != "approved" || status.Grant != grant || status.Mode != r.Mode || status.Path != r.Path {
			break
		}
		if err = sleepCtx(ctx, min(time.Second, time.Until(deadline))); err != nil {
			break
		}
	}
	end, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.do(end, "POST", "/v2/env/grants/"+grant+"/checkin", nil, nil)
	return nil
}

// Reap only indices on the verified private RAM mount whose holder has lost
// its directory lease. No process IDs or persisted bearer values are trusted.
func ReapEnv() error {
	root, err := ramRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	if err = lockedDir(root); err != nil {
		return err
	}
	names, err := root.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, slot := range names {
		if !strings.HasPrefix(slot, "env-") {
			continue
		}
		r, err := readRecord(root, slot)
		if err != nil || !validRecord(r) {
			continue
		}
		fd, err := unix.Openat(int(root.Fd()), r.Base, dirFlags, 0)
		if err == nil {
			err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
			unix.Close(fd)
			if err != nil {
				continue
			}
		} else if !errors.Is(err, unix.ENOENT) {
			continue
		}
		// One checkout that cannot be cleaned up must not stop the others (nor every later
		// checkout, which runs this first).
		_ = cleanupFile(root, slot, r)
	}
	return nil
}

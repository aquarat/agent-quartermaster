package release

import (
	"encoding/json"
	"strings"
	"testing"
)

func testMore(c string) Sums { return Sums{LinuxARM: strings.Repeat(c, 64)} }

func TestMoreManifest(t *testing.T) {
	text := testMore("a").MoreText()
	if text != strings.Repeat("a", 64)+"  aqmas-linux-arm\n" {
		t.Fatalf("%q", text)
	}
	if got, err := ParseMore([]byte(text)); err != nil || len(got) != 1 || got[LinuxARM] != strings.Repeat("a", 64) {
		t.Fatal(got, err)
	}
	// A name this version does not know is parsed and skipped by KnownMore: a later release
	// adds a build as a new line, and this version keeps working.
	later := text + strings.Repeat("b", 64) + "  aqmas-linux-riscv64\n" + strings.Repeat("c", 64) + "  aqmasd-linux-amd64\n" + strings.Repeat("d", 64) + "  aqmas-windows-amd64.exe\n"
	all, err := ParseMore([]byte(later))
	if err != nil || len(all) != 4 {
		t.Fatal(all, err)
	}
	if k := all.KnownMore(); len(k) != 1 || k[LinuxARM] != strings.Repeat("a", 64) || k.MoreText() != text {
		t.Fatal(k)
	}
	// Only unknown names: parsed, nothing known.
	if all, err := ParseMore([]byte(strings.Repeat("b", 64) + "  aqmas-linux-riscv64\n")); err != nil || all.KnownMore() != nil {
		t.Fatal(all, err)
	}
	hash := strings.Repeat("e", 64)
	for _, bad := range []string{
		"", "\n", text + text, // empty, duplicate
		strings.Replace(text, "  ", " *", 1), strings.ToUpper(text), // binary-mode marker, upper-case digest
		"xyz  " + LinuxARM + "\n",                                                    // a known name with a bad digest
		text + "xyz  aqmas-linux-riscv64\n",                                          // an unknown name with a bad digest
		text + hash + "  ../aqmas-linux-riscv64\n",                                   // not a build name
		text + hash + "  .hidden\n", text + hash + "  a b\n", text + hash + "  -x\n", // not a plain file name
		text + hash + "  aqmas-darwin-amd64\n",                     // listed in SHA256SUMS.extra
		text + hash + "  aqmas-linux-arm64\n",                      // listed in SHA256SUMS
		text + hash + "  aqmas-" + strings.Repeat("x", 130) + "\n", // too long
	} {
		if _, err := ParseMore([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	// Any plain file name a later release may add is skipped, not refused (the pattern can never
	// be widened once readers exist).
	for _, name := range []string{"aqmas-linux", "aqmas-Linux-arm", "aqmas-linux-amd64-v3", "aqmas-linux-arm.sig", "aqmas.sbom.json", "aqmas-windows-arm64.exe"} {
		if all, err := ParseMore([]byte(text + hash + "  " + name + "\n")); err != nil || len(all.KnownMore()) != 1 {
			t.Fatalf("%s: %v %v", name, all, err)
		}
	}
	// Neither stricter file gains the line.
	if _, err := ParseExtra([]byte(testExtra("a").ExtraText() + text)); err == nil {
		t.Fatal("ParseExtra accepted an aqmas-linux-arm line")
	}
	if _, err := Parse([]byte(testSums("a").Text() + text)); err == nil {
		t.Fatal("Parse accepted an aqmas-linux-arm line")
	}
	if !NeedsMore("0.18.0") || !NeedsMore("1.0.0") || NeedsMore("0.17.1") || NeedsMore("0.9.3") || NeedsMore("x") {
		t.Fatal("NeedsMore")
	}
}

func TestSourcesFillMore(t *testing.T) {
	good := testSums("a")
	extra := testExtra("e").ExtraText()
	ghMore, secondMore := testMore("9").MoreText(), testMore("9").MoreText()
	gh := fakeMoreSource(t, true, func() string { return good.Text() }, func() string { return extra }, func() string { return ghMore })
	forge := fakeMoreSource(t, false, func() string { return good.Text() }, func() string { return extra }, func() string { return secondMore })
	only := Sources{GitHub: Source{API: gh.URL + "/repos/example/aqmas"}}
	both := Sources{GitHub: only.GitHub, Second: Source{API: forge.URL + "/api/v1/repos/example/aqmas"}}
	commit := strings.Repeat("c", 40)
	m := Metadata{Version: "0.18.0", Commit: commit}

	if err := only.Fill(t.Context(), &m); err != nil || !m.Valid() || m.Hash(LinuxARM) != strings.Repeat("9", 64) || m.Hash(DarwinAMD) != strings.Repeat("e", 64) {
		t.Fatalf("GitHub only: %v %+v", err, m)
	}
	if err := both.Fill(t.Context(), &m); err != nil || !m.Valid() || m.Compared() != 2 || m.Hash(LinuxARM) == "" {
		t.Fatalf("two agreeing sources: %v %+v", err, m)
	}
	// A later release lists a build this version does not know: accepted, not recorded.
	ghMore = testMore("9").MoreText() + strings.Repeat("f", 64) + "  aqmas-linux-riscv64\n"
	secondMore = ghMore
	if err := both.Fill(t.Context(), &m); err != nil || !m.Valid() || len(m.More) != 1 || m.Hash(LinuxARM) != strings.Repeat("9", 64) {
		t.Fatalf("an unknown build refused: %v %+v", err, m)
	}
	// ... and the sources must agree on it too, though this version does not use it.
	secondMore = testMore("9").MoreText() + strings.Repeat("0", 64) + "  aqmas-linux-riscv64\n"
	if err := both.Fill(t.Context(), &m); err == nil || !strings.Contains(err.Error(), "SHA256SUMS.more) disagree") {
		t.Fatalf("sources that differ on an unknown build accepted: %v", err)
	}
	// A MoreSums with no known build: valid, nothing recorded.
	ghMore = strings.Repeat("f", 64) + "  aqmas-linux-riscv64\n"
	if err := only.Fill(t.Context(), &m); err != nil || !m.Valid() || m.More != nil || m.Hash(LinuxARM) != "" {
		t.Fatalf("no known build: %v %+v", err, m)
	}
	// Before 0.18.0 the file is optional; from 0.18.0 on a source without it is refused.
	ghMore, secondMore = "", ""
	for _, v := range []string{"0.17.1", "0.9.3"} {
		old := Metadata{Version: v, Commit: commit}
		if err := both.Fill(t.Context(), &old); err != nil || !old.Valid() || old.More != nil || old.Extra == nil {
			t.Fatalf("%s without SHA256SUMS.more: %v %+v", v, err, old)
		}
	}
	for _, v := range []string{"0.18.0", "0.18.1", "1.0.0"} {
		stripped := Metadata{Version: v, Commit: commit}
		if err := both.Fill(t.Context(), &stripped); err == nil || !strings.Contains(err.Error(), "has no SHA256SUMS.more") {
			t.Fatalf("%s without SHA256SUMS.more accepted: %v", v, err)
		}
	}
	// One source has it and the other not, or they differ: a disagreement.
	for _, c := range [][2]string{{testMore("9").MoreText(), ""}, {testMore("9").MoreText(), testMore("8").MoreText()}} {
		ghMore, secondMore = c[0], c[1]
		if err := both.Fill(t.Context(), &m); err == nil || !strings.Contains(err.Error(), "disagree") {
			t.Fatalf("%q vs %q accepted: %v", c[0], c[1], err)
		}
	}
	ghMore, secondMore = "", testMore("9").MoreText()
	if err := both.Fill(t.Context(), &m); err == nil || !strings.Contains(err.Error(), "has no SHA256SUMS.more") {
		t.Fatalf("GitHub without the file accepted: %v", err)
	}
	// A malformed file is an error, not an absent one, and a known name with a bad digest
	// is refused.
	for _, bad := range []string{good.Text(), "xyz  aqmas-linux-arm\n"} {
		ghMore = bad
		if err := only.Fill(t.Context(), &m); err == nil {
			t.Fatalf("malformed SHA256SUMS.more %q accepted", bad)
		}
	}
}

func TestMetadataMoreRecord(t *testing.T) {
	commit := strings.Repeat("c", 40)
	m := Metadata{Version: "0.18.0", Commit: commit, GitHub: testSums("a"), Extra: testExtra("e"), More: testMore("9")}
	for _, wire := range func() [][]byte { a, _ := json.Marshal(m); b, _ := m.LegacyJSON(); return [][]byte{a, b} }() {
		if !strings.Contains(string(wire), `"more":{"aqmas-linux-arm":"`) {
			t.Fatalf("no more member: %s", wire)
		}
		var back Metadata
		if err := json.Unmarshal(wire, &back); err != nil || !back.Valid() || back.Hash(LinuxARM) != strings.Repeat("9", 64) || back.Hash(DarwinAMD) != strings.Repeat("e", 64) {
			t.Fatalf("round trip %s: %v %+v", wire, err, back)
		}
		// A reader of 0.17.1 knows github/second/extra only: what it checks is unchanged.
		var old struct{ GitHub, Extra Sums }
		if err := json.Unmarshal(wire, &old); err != nil || !old.GitHub.Valid() || !old.Extra.ValidExtra() {
			t.Fatalf("old reader: %s", wire)
		}
	}
	// A record made before 0.18.0 has no "more" and stays valid.
	var before Metadata
	if err := json.Unmarshal([]byte(`{"version":"0.17.1","commit":"`+commit+`","github":`+mustJSON(testSums("a"))+`,"extra":`+mustJSON(testExtra("e"))+`,"sources":1}`), &before); err != nil || !before.Valid() || before.More != nil || before.Hash(LinuxARM) != "" {
		t.Fatalf("a 0.17.1 record: %v %+v", err, before)
	}
	// A newer bastion's record may hold builds this version does not know.
	newer := m
	newer.More = Sums{LinuxARM: strings.Repeat("9", 64), "aqmas-linux-riscv64": strings.Repeat("f", 64)}
	if !newer.Valid() || newer.Hash("aqmas-linux-riscv64") != "" {
		t.Fatal("a newer record refused")
	}
	// Names this version does not know are neither checked nor used, whatever they look like:
	// a build of SHA256SUMS or SHA256SUMS.extra is always read from its own member.
	odd := m
	odd.More = Sums{LinuxARM: strings.Repeat("9", 64), "aqmas-linux-riscv64": "x", "../x": "y", "aqmas-linux-arm64": strings.Repeat("8", 64)}
	if !odd.Valid() || odd.Hash("aqmas-linux-arm64") != odd.GitHub["aqmas-linux-arm64"] || odd.Hash("../x") != "" {
		t.Fatal("a record with names this version cannot judge")
	}
	for _, bad := range []Sums{{}, {LinuxARM: "x"}, {LinuxARM: "x", "aqmas-linux-riscv64": strings.Repeat("f", 64)}} {
		if (Metadata{Version: "0.18.0", Commit: commit, GitHub: testSums("a"), More: bad}).Valid() {
			t.Fatalf("invalid more %v accepted", bad)
		}
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

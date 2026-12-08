package envset

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// test/vectors/envfiles.json (decision 261208-130000-01): edit commitments with file
// entries, the wire form of entries, and the limits, shared with the page (web/test). Written
// by this test with AQMAS_UPDATE_VECTORS=1, checked otherwise.
const filesVectorPath = "../../test/vectors/envfiles.json"

type commitVector struct {
	Org, Service, Set string
	Revision          int
	Edit              json.RawMessage `json:"edit"`
	Commitment        string          `json:"commitment"`
}

type filesVectors struct {
	Commitments []commitVector    `json:"commitments"`
	Wire        []json.RawMessage `json:"wire"`
	Limits      map[string]int    `json:"limits"`
	Valid       []string          `json:"valid_file_names"`
	Invalid     []string          `json:"invalid_file_names"`
}

func filesFixture() filesVectors {
	bin := string([]byte{0, 1, 2, 0xff, 0xfe, '\n', 0})
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	edits := []Edit{
		{Op: "merge", Salt: bytes.Repeat([]byte{7}, 32), Entries: []Entry{{Name: "TLS_CERT", Value: pem, File: "cert.pem"}, {Name: "TLS_KEY", Value: bin, File: "key.der"}, {Name: "APP_URL", Value: "https://example.invalid"}}, Remove: []string{"OLD_TOKEN"}},
		{Op: "put", Salt: bytes.Repeat([]byte{8}, 32), Entries: []Entry{{Name: "KUBECONFIG_DATA", Value: "apiVersion: v1\n", File: "kubeconfig"}}},
		// Text only: the commitment every earlier version computed.
		{Op: "import", Salt: bytes.Repeat([]byte{9}, 32), Entries: []Entry{{Name: "APP_TOKEN", Value: "a=b"}}},
	}
	var v filesVectors
	for _, e := range edits {
		b := Binding{Org: "11111111111111111111111111111111", Service: "22222222222222222222222222222222", Set: "0123456789abcdef0123456789abcdef", Revision: 3}
		c, err := e.Commit(b)
		if err != nil {
			panic(err)
		}
		raw, _ := json.Marshal(e)
		v.Commitments = append(v.Commitments, commitVector{b.Org, b.Service, b.Set, b.Revision, raw, c})
	}
	for _, e := range []Entry{{Name: "A_TOKEN", Value: "x"}, {Name: "A_FILE", Value: bin, File: "a.bin"}} {
		raw, _ := json.Marshal(e)
		v.Wire = append(v.Wire, raw)
	}
	v.Limits = map[string]int{"max_file_bytes": MaxFileBytes, "max_set_bytes": MaxSetBytes, "max_text_bytes": MaxBytes, "max_value_bytes": 8192, "max_keys": 64}
	v.Valid = []string{"cert.pem", "key.der", "kubeconfig", "a", "Service_Account-1.json", strings.Repeat("a", 128)}
	v.Invalid = []string{"", ".", "..", ".env", "-x", "a/b", "a b", "ä.pem", strings.Repeat("a", 129), "a\nb"}
	return v
}

func TestFileVectors(t *testing.T) {
	want := filesFixture()
	b, _ := json.MarshalIndent(want, "", "  ")
	b = append(b, '\n')
	if os.Getenv("AQMAS_UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(filesVectorPath, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filesVectorPath)
	if err != nil || !bytes.Equal(got, b) {
		t.Fatalf("%s is stale (AQMAS_UPDATE_VECTORS=1 go test ./internal/envset rewrites it): %v", filesVectorPath, err)
	}
	for _, n := range want.Valid {
		if !ValidFileName(n) {
			t.Errorf("valid %q refused", n)
		}
	}
	for _, n := range want.Invalid {
		if ValidFileName(n) {
			t.Errorf("invalid %q accepted", n)
		}
	}
}

func TestFileEntryWire(t *testing.T) {
	bin := string([]byte{0, 0xff, 'x'})
	in := []Entry{{Name: "A_TOKEN", Value: "v"}, {Name: "A_FILE", Value: bin, File: "f.bin"}}
	b, err := json.Marshal(in)
	if err != nil || string(b) != `[{"name":"A_TOKEN","value":"v"},{"name":"A_FILE","file":"f.bin","data":"AP94"}]` {
		t.Fatalf("%s %v", b, err)
	}
	var out []Entry
	if err = json.Unmarshal(b, &out); err != nil || !slices.Equal(out, in) {
		t.Fatalf("%+v %v", out, err)
	}
	for _, bad := range []string{
		`{"name":"A","file":"f","data":"AP94","value":"x"}`, // both
		`{"name":"A","file":"f"}`,                           // no data
		`{"name":"A","data":"AP94"}`,                        // data without a file name
		`{"name":"A","file":"f","data":"AP9="}`,             // not canonical
		`{"name":"A","file":"f","data":"AP94\n"}`,           // not canonical
	} {
		var e Entry
		if json.Unmarshal([]byte(bad), &e) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// A text value's commitment does not move: the file marker only appears for a file.
	e := Edit{Op: "put", Salt: bytes.Repeat([]byte{1}, 32), Entries: []Entry{{Name: "A_KEY", Value: "x"}}}
	f := e
	f.Entries = []Entry{{Name: "A_KEY", Value: "x", File: "x"}}
	c1, _ := e.Commit(Binding{Revision: 1})
	c2, _ := f.Commit(Binding{Revision: 1})
	if c1 == "" || c1 == c2 {
		t.Fatal("a file and a text value must commit differently")
	}
}

func TestFileLimits(t *testing.T) {
	big := strings.Repeat("x", MaxFileBytes)
	ok := []Entry{{Name: "A_FILE", Value: big, File: "a"}, {Name: "B_FILE", Value: big, File: "b"}, {Name: "C_FILE", Value: big, File: "c"}}
	if err := CheckEntries(ok); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]Entry{
		"too big":         {{Name: "A_FILE", Value: big + "x", File: "a"}},
		"empty":           {{Name: "A_FILE", Value: "", File: "a"}},
		"same file name":  {{Name: "A_FILE", Value: "1", File: "a"}, {Name: "B_FILE", Value: "2", File: "a"}},
		"bad file name":   {{Name: "A_FILE", Value: "1", File: "../a"}},
		"set over 256KiB": append(slices.Clone(ok), Entry{Name: "D_FILE", Value: big, File: "d"}),
	} {
		if CheckEntries(bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A binary file is fine; the same bytes as a text value are not.
	if CheckEntries([]Entry{{Name: "A_FILE", Value: "\x00\xff", File: "a"}}) != nil || CheckEntries([]Entry{{Name: "A_FILE", Value: "\x00\xff"}}) == nil {
		t.Fatal("binary rules")
	}
}

func TestOnly(t *testing.T) {
	names := []string{"A", "B", "C"}
	if CheckOnly(nil, names) != nil || CheckOnly([]string{"A", "C"}, names) != nil {
		t.Fatal("valid only refused")
	}
	for _, bad := range [][]string{{}, {"C", "A"}, {"A", "A"}, {"D"}} {
		if CheckOnly(bad, names) == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if got := NormaliseOnly([]string{"B,A", " C ", "A", ""}); !slices.Equal(got, []string{"A", "B", "C"}) {
		t.Fatal(got)
	}
	if got := Released(names, []string{"B"}); !slices.Equal(got, []string{"B"}) {
		t.Fatal(got)
	}
	if got := Released(names, nil); !slices.Equal(got, names) {
		t.Fatal(got)
	}
}

package fjaccess

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRegistryAccess(t *testing.T) {
	ok := Access{Repositories: []string{}, Level: LevelWrite, Caps: []string{CapRegistry}, Registry: []string{"acme", "widgets"}}
	if err := ok.Validate(false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Access{
		{Repositories: []string{}, Level: LevelWrite, Caps: []string{CapRegistry}},                                 // the capability without owners
		{Repositories: []string{"acme/x"}, Level: LevelWrite, Caps: []string{}, Registry: []string{"acme"}},        // owners without the capability
		{Repositories: []string{}, Level: LevelWrite, Caps: []string{CapRegistry}, Registry: []string{"b", "a"}},   // unsorted
		{Repositories: []string{}, Level: LevelWrite, Caps: []string{CapRegistry}, Registry: []string{"Acme"}},     // upper case
		{Repositories: []string{}, Level: LevelWrite, Caps: []string{CapRegistry}, Registry: []string{"acme/dev"}}, // not an owner
	} {
		if bad.Validate(false) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	narrower := Access{Repositories: []string{}, Level: LevelRead, Caps: []string{CapRegistry}, Registry: []string{"widgets"}}
	if !narrower.Within(ok) || ok.Within(narrower) {
		t.Fatal("Within")
	}
	// A grant without registry owners keeps its JSON as before.
	b, _ := json.Marshal(Access{Repositories: []string{"a/b"}, Level: "read", Caps: []string{}})
	if strings.Contains(string(b), "registry") {
		t.Fatalf("%s", b)
	}
}

func TestRegistryBounds(t *testing.T) {
	b := DefaultBounds()
	if !strings.Contains(strings.Join(b.Caps, ","), CapRegistry) {
		t.Fatal("a new item's bounds lack the registry capability")
	}
	ask := Access{Repositories: []string{}, Level: LevelWrite, Caps: []string{CapRegistry}, Registry: []string{"widgets"}}
	if err := b.Admits(ask); err != nil {
		t.Fatal(err)
	}
	b.Repositories = []string{"acme/*", "widgets/web"}
	if err := b.Admits(ask); err == nil || !strings.Contains(err.Error(), "widgets/*") {
		t.Fatalf("an owner outside the bounds: %v", err)
	}
	b.Repositories = []string{"widgets/*"}
	if err := b.Admits(ask); err != nil {
		t.Fatal(err)
	}
	b.Caps = []string{"account"}
	if err := b.Admits(ask); err == nil {
		t.Fatal("admitted without the capability in the bounds")
	}
	// The registry address.
	for _, u := range []string{"", "https://forge.example.com", "https://forge.example.com:8443", "https://192.0.2.7:443", "https://[2001:db8::1]:8443"} {
		x := DefaultBounds()
		x.RegistryURL = u
		if err := x.Validate(); err != nil {
			t.Fatalf("%q: %v", u, err)
		}
	}
	for _, u := range []string{"http://forge.example.com", "https://Forge.example.com", "https://forge.example.com/", "https://forge.example.com/v2", "https://u@forge.example.com", "https://forge.example.com:0", "https://forge.example.com:70000", "https://forge.example.com?x", "https://-x.example.com"} {
		x := DefaultBounds()
		x.RegistryURL = u
		if x.Validate() == nil {
			t.Fatalf("%q accepted", u)
		}
	}
	// Bounds without a registry address keep their JSON as before.
	j, _ := json.Marshal(DefaultBounds())
	if strings.Contains(string(j), "registry_url") {
		t.Fatalf("%s", j)
	}
}

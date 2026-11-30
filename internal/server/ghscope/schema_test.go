package ghscope

import "testing"

func TestSchemaLoads(t *testing.T) {
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	if s.Query == nil || s.Mutation == nil || s.Types["Repository"] == nil {
		t.Fatal("schema incomplete")
	}
}

package linscope

import (
	_ "embed"
	"sync"

	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
)

// Linear's public GraphQL schema (schema/README.md: source, commit, MIT licence).
//
//go:embed schema/schema.graphql
var schemaText string

var (
	schemaOnce sync.Once
	schemaDoc  *ast.Schema
	schemaErr  error
)

// Schema is the embedded schema, parsed once.
func Schema() (*ast.Schema, error) {
	schemaOnce.Do(func() {
		schemaDoc, schemaErr = gqlparser.LoadSchema(&ast.Source{Name: "linear.graphql", Input: schemaText, BuiltIn: false})
	})
	return schemaDoc, schemaErr
}

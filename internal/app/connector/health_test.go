package connector

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// Healths is what a tally iterates to give every state a bucket (the estate
// overview's connectors section). A Health const left out of it is a state
// that tally drops without a word, so the list is read against the consts
// declared in domain.go.
func TestHealthsListsEveryHealth(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "domain.go", nil, 0)
	require.NoError(t, err)
	var declared []Health
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Health" {
				continue
			}
			for _, v := range vs.Values {
				lit, ok := v.(*ast.BasicLit)
				require.Truef(t, ok, "a Health const must be a string literal")
				s, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				declared = append(declared, Health(s))
			}
		}
	}
	require.NotEmpty(t, declared, "no Health consts parsed: the walk is broken")
	require.ElementsMatch(t, declared, Healths)
}

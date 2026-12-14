package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inventoryScanners are the folders of the inventory scanners. With
// --all-users, the endpoint source gives them the fence of the home of
// another user in inventory.Files. A scanner that reads the disk another way
// would read the home of that user with no fence.
var inventoryScanners = []string{"internal/endpoint/aitool", "internal/endpoint/inventory/scanners"}

// diskReads are the functions that read the disk with no fence, by the
// path of their package.
var diskReads = map[string][]string{
	"os":            {"ReadFile", "Open", "OpenFile", "Stat", "Lstat", "ReadDir", "DirFS"},
	"path/filepath": {"Glob", "Walk", "WalkDir"},
}

// diskReadsAllowed are the functions of the inventory scanners that read the
// disk with no fence, as "file:function".
var diskReadsAllowed = map[string]bool{
	// ownHome compares the home that a scan reads with the home of the
	// process. It reads the home folder itself, not a file in it.
	"internal/endpoint/aitool/mcp_app.go:ownHome": true,
}

// TestInventoryScannersReadThroughFiles keeps each read of an inventory
// scanner in inventory.Files.
func TestInventoryScannersReadThroughFiles(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range inventoryScanners {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for _, v := range diskReadsIn(t, path) {
				if !diskReadsAllowed[rel+":"+v.fn] {
					assert.Fail(t, "an inventory scanner reads the disk with no fence", "%s:%d: %s in %s. Read through inventory.Files.", rel, v.line, v.call, v.fn)
				}
			}
			return nil
		})
		require.NoError(t, err)
	}
}

type diskRead struct {
	line int
	call string
	fn   string
}

// diskReadsIn returns each use of a function of diskReads in a Go file,
// with the function that holds it.
func diskReadsIn(t *testing.T, path string) []diskRead {
	t.Helper()
	src, err := os.ReadFile(path)
	require.NoError(t, err)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	require.NoError(t, err)
	names := map[string]string{}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || diskReads[p] == nil {
			continue
		}
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = p
	}
	var out []diskRead
	for _, decl := range file.Decls {
		fn := "package level"
		if f, ok := decl.(*ast.FuncDecl); ok {
			fn = f.Name.Name
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkg, ok := names[id.Name]
			if !ok {
				return true
			}
			for _, f := range diskReads[pkg] {
				if sel.Sel.Name == f {
					out = append(out, diskRead{line: fset.Position(sel.Pos()).Line, call: fmt.Sprintf("%s.%s", id.Name, f), fn: fn})
				}
			}
			return true
		})
	}
	return out
}

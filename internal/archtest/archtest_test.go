package archtest

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const module = "github.com/safedep/vet/v2"

const safedepAPI = "buf.build/gen/go/safedep/api"

// legacyV1 lists the v1 packages that v2 still keeps as a reference. The
// import rules skip them. Each phase deletes the v1 packages that it
// replaces and removes them from this list. A listed path that does not
// exist fails the test, so the list only shrinks.
var legacyV1 = []string{
	module + "/internal/analytics",
}

// publicPackages are the plugin API. They import nothing from internal.
var publicPackages = []string{
	module + "/model",
	module + "/finding",
	module + "/report",
	module + "/plugin",
}

// apiAllowed are the only v2 packages that import the SafeDep API contract.
// The stub server of the acceptance suite speaks it to stand in for SafeDep.
var apiAllowed = []string{
	module + "/internal/plugins/enrichers",
	module + "/internal/plugins/cloud",
	module + "/test/acceptance/stub",
}

// packageMessages is the one SafeDep API package that model and egress
// import: model for the ecosystem enum and the wire form of a package
// version, and egress to return that wire form from egress.Wire.
const packageMessages = safedepAPI + "/protocolbuffers/go/safedep/messages/package/v1"

// wireGates are the packages outside apiAllowed that import packageMessages
// and no other package of the API.
var wireGates = []string{
	module + "/model",
	module + "/internal/plugins/internal/egress",
}

// dryIdentity is the dry package that owns the identity rules. Only model
// imports it, so the rules stay behind model.PackageVersion.
const dryIdentity = "github.com/safedep/dry/api/pb"

type pkgInfo struct {
	path    string
	imports []string
	deps    []string
}

func listPackages(t *testing.T) []pkgInfo {
	t.Helper()

	statSources(t)
	cmd := exec.Command("go", "list", "-f", `{{.ImportPath}}|{{join .Imports ","}}|{{join .Deps ","}}`, module+"/...")
	cmd.Dir = repoRoot(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, stderr.String())

	var pkgs []pkgInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "|", 3)
		require.Len(t, parts, 3)
		pkgs = append(pkgs, pkgInfo{path: parts[0], imports: split(parts[1]), deps: split(parts[2])})
	}
	require.NoError(t, sc.Err())
	require.NotEmpty(t, pkgs)
	return pkgs
}

// statSources stats every Go file and go.mod. The test cache then keys on
// them, because "go list" runs in another process that the cache cannot see.
func statSources(t *testing.T) {
	t.Helper()

	root := repoRoot(t)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") || d.Name() == "go.mod" {
			_, err := os.Stat(path)
			return err
		}
		return nil
	})
	require.NoError(t, err)
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	return filepath.Join(wd, "..", "..")
}

func under(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func underAny(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if under(path, p) {
			return true
		}
	}
	return false
}

func isLegacy(path string) bool {
	return underAny(path, legacyV1)
}

func TestLegacyListOnlyShrinks(t *testing.T) {
	pkgs := listPackages(t)
	for _, prefix := range legacyV1 {
		found := false
		for _, p := range pkgs {
			if under(p.path, prefix) {
				found = true
				break
			}
		}
		assert.True(t, found, "legacy v1 path %s no longer exists: remove it from legacyV1", prefix)
	}
}

func TestPublicPackagesImportNoInternal(t *testing.T) {
	for _, p := range listPackages(t) {
		if !underAny(p.path, publicPackages) {
			continue
		}
		for _, d := range p.deps {
			assert.False(t, under(d, module+"/internal"), "public package %s depends on %s", p.path, d)
		}
	}
}

func TestModelHasNoExtractionOrStorageTypes(t *testing.T) {
	banned := []string{
		"entgo.io/ent",
		"github.com/google/osv-scanner",
		"github.com/google/osv-scalibr",
		module + "/ent",
		module + "/pkg",
	}
	for _, p := range listPackages(t) {
		if !under(p.path, module+"/model") {
			continue
		}
		for _, d := range p.deps {
			assert.False(t, underAny(d, banned), "model package %s depends on %s", p.path, d)
		}
	}
}

func TestOnlyEnrichersAndCloudImportTheAPI(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || underAny(p.path, apiAllowed) {
			continue
		}
		for _, imp := range p.imports {
			if underAny(p.path, wireGates) && imp == packageMessages {
				continue
			}
			assert.False(t, under(imp, safedepAPI), "package %s imports %s", p.path, imp)
		}
	}
}

// TestOnlyModelImportsTheIdentityRules keeps each ecosystem rule behind
// model.PackageVersion. A package that needs a name, a key or an order asks
// model.
func TestOnlyModelImportsTheIdentityRules(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || under(p.path, module+"/model") {
			continue
		}
		for _, imp := range p.imports {
			assert.NotEqual(t, dryIdentity, imp, "package %s imports %s", p.path, imp)
		}
	}
}

// drySemver orders versions as semver, which is wrong for PyPI, Maven and
// other ecosystems. model.PackageVersion.Compare orders under the rule of
// each ecosystem.
const drySemver = "github.com/safedep/dry/semver"

func TestNoPackageImportsSemverOrder(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) {
			continue
		}
		for _, imp := range p.imports {
			assert.NotEqual(t, drySemver, imp, "package %s orders versions with %s. Use model.PackageVersion.Compare", p.path, imp)
		}
	}
}

// wireHelper is the one file outside model that builds the wire form of a
// package for a SafeDep API. egress.Wire asks the decision table of egress
// first, so a package name of an ecosystem that vet keeps on the machine
// never reaches a request.
const wireHelper = "internal/plugins/internal/egress/egress.go"

// wireTypes are the types of the package messages that hold a package name.
var wireTypes = map[string]bool{
	"PackageVersion": true, "PackageVersion_builder": true,
	"Package": true, "Package_builder": true,
}

// TestWireFormGoesThroughEgress fails on code outside model and egress.Wire
// that builds the wire form of a package: a use of RawProto, as a call or as
// a method value, or a value of a package message that holds a name. A
// sender that builds the wire form another way could skip egress. The test
// reads the Go syntax, not the types, so a value that new(T) makes and that
// setters fill does not show here.
func TestWireFormGoesThroughEgress(t *testing.T) {
	root := repoRoot(t)
	_, err := os.Stat(filepath.Join(root, wireHelper))
	require.NoError(t, err, "the wire helper moved: update wireHelper")
	for path, src := range sourcesOutside(t, []string{module + "/model"}) {
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		rel = filepath.ToSlash(rel)
		if rel == wireHelper {
			continue
		}
		for _, v := range wireViolations(t, path, src) {
			assert.Fail(t, "only egress.Wire builds the wire form of a package", "%s:%s. Call egress.Wire.", rel, v)
		}
	}
}

// wireViolations returns each place in a Go file that builds the wire form
// of a package, as "line: what".
func wireViolations(t *testing.T, path, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var messages []string
	for _, imp := range file.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != packageMessages {
			continue
		}
		name := "packagev1"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		messages = append(messages, name)
	}
	isWireType := func(e ast.Expr) bool {
		switch x := e.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			return ok && slices.Contains(messages, id.Name) && wireTypes[x.Sel.Name]
		case *ast.Ident:
			return slices.Contains(messages, ".") && wireTypes[x.Name]
		}
		return false
	}
	var out []string
	at := func(n ast.Node, what string) {
		out = append(out, fmt.Sprintf("%d: %s", fset.Position(n.Pos()).Line, what))
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "RawProto" {
				at(x, "uses RawProto")
			}
		case *ast.CompositeLit:
			if x.Type != nil && isWireType(x.Type) {
				at(x, "builds a package message")
			}
		case *ast.CallExpr:
			if fn, ok := x.Fun.(*ast.Ident); ok && fn.Name == "new" && len(x.Args) == 1 && isWireType(x.Args[0]) {
				at(x, "makes a package message")
			}
		}
		return true
	})
	return out
}

// purlIdentity matches a PURL that the code compares or uses as a map key.
// A PURL is for display and for the wire. A name that forms no PURL has an
// empty PURL, so two packages would have the same PURL.
var purlIdentity = regexp.MustCompile(`\.(?:Canonical)?PURL(\(\))?\s*[!=]=\s*[^"\s]|[!=]=\s*[\w.]+\.(?:Canonical)?PURL\b|\[[^\]\n]*\.(?:Canonical)?PURL(\(\))?\]`)

// TestPackagesCompareByKey keeps the identity of a package in
// model.PackageVersion: Equal, Key and NameKey, never the PURL string.
func TestPackagesCompareByKey(t *testing.T) {
	for path, src := range sourcesOutside(t, []string{module + "/model"}) {
		assert.Empty(t, purlIdentity.FindAllString(src, -1), "%s uses a PURL as the identity of a package", path)
	}
}

// sourcesOutside returns the non-test Go files of vet, by path, that are
// not in the allowed packages.
func sourcesOutside(t *testing.T, allowed []string) map[string]string {
	t.Helper()
	root := repoRoot(t)
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := module + "/" + filepath.ToSlash(rel)
		if underAny(pkg, allowed) || isLegacy(pkg) {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[path] = string(src)
		return nil
	})
	require.NoError(t, err)
	return out
}

// apiURLReader is the one file that reads cloud.endpoints.api. It asks the
// link of the machine, which drops the key on a managed endpoint.
const apiURLReader = "internal/runner/cloud.go"

// TestOnlyTheCloudOfARunReadsTheAPIURL fails on code that reads
// cloud.endpoints.api outside runner.OpenCloud. On a managed endpoint each
// call of a run goes to the address of the shared managed file, so a caller
// that reads the key itself could send the credential of the run to a host
// that the user sets.
func TestOnlyTheCloudOfARunReadsTheAPIURL(t *testing.T) {
	root := repoRoot(t)
	_, err := os.Stat(filepath.Join(root, apiURLReader))
	require.NoError(t, err, "the reader of cloud.endpoints.api moved: update apiURLReader")
	for path, src := range sourcesOutside(t, []string{module + "/internal/config"}) {
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		rel = filepath.ToSlash(rel)
		if rel == apiURLReader {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		require.NoError(t, err)
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "API" {
				return true
			}
			if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Endpoints" {
				assert.Fail(t, "only runner.OpenCloud reads cloud.endpoints.api", "%s:%d. Use the APIURL of runner.Cloud.", rel, fset.Position(sel.Pos()).Line)
			}
			return true
		})
	}
}

// TestTUIIsSelfContained keeps internal/tui free to move to dry/tui
// (decisions D15). It imports no vet package outside itself, and no other
// vet package imports dry/tui.
func TestTUIIsSelfContained(t *testing.T) {
	tui := module + "/internal/tui"
	for _, p := range listPackages(t) {
		inside := under(p.path, tui)
		for _, imp := range p.imports {
			if inside {
				assert.False(t, under(imp, module) && !under(imp, tui), "package %s imports %s", p.path, imp)
				continue
			}
			if !isLegacy(p.path) {
				assert.False(t, under(imp, "github.com/safedep/dry/tui"), "package %s imports %s", p.path, imp)
			}
		}
	}
}

// scalibrAllowed are the only v2 packages that import Scalibr. The plugin
// package holds the Extractor alias, and the adapter converts at the
// boundary (package design, section 3.1).
var scalibrAllowed = []string{
	module + "/plugin",
	module + "/internal/plugins/extractors",
	module + "/internal/plugins/sources",
}

func TestOnlyExtractorsImportScalibr(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || underAny(p.path, scalibrAllowed) {
			continue
		}
		for _, imp := range p.imports {
			assert.False(t, under(imp, "github.com/google/osv-scalibr"), "package %s imports %s", p.path, imp)
		}
	}
}

// stdLogAllowed are the only packages that import the standard log
// package. internal/app sends it to dry/log. The report tool of the
// acceptance suite is a program of its own. A library or a vet package that
// writes to the standard log prints on stderr with no flag, past the view.
var stdLogAllowed = []string{
	module + "/internal/app",
	module + "/test/acceptance/report",
}

func TestOnlyAppImportsTheStandardLog(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || underAny(p.path, stdLogAllowed) {
			continue
		}
		assert.NotContains(t, p.imports, "log", "package %s imports the standard log package. Use github.com/safedep/dry/log.", p.path)
	}
}

// codeParserAllowed are the only packages that read source code with
// safedep/code: the code usage enricher and the hidden-code check. A second
// path to the parser would need its own size, node and time limits for
// hostile files.
var codeParserAllowed = []string{
	module + "/internal/plugins/enrichers/codeusage",
	module + "/internal/plugins/internal/hiddencode",
}

func TestOnlyCodeChecksImportTheParser(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || underAny(p.path, codeParserAllowed) {
			continue
		}
		for _, imp := range p.imports {
			assert.False(t, under(imp, "github.com/safedep/code"), "package %s imports %s", p.path, imp)
			assert.False(t, under(imp, "github.com/smacker/go-tree-sitter"), "package %s imports %s", p.path, imp)
		}
	}
}

// A grammar comes from safedep/code, which parses with limits. vet imports
// go-tree-sitter only for the node type that the safedep/code API returns.
func TestNoPackageImportsAGrammar(t *testing.T) {
	for _, p := range listPackages(t) {
		for _, imp := range p.imports {
			assert.False(t, strings.HasPrefix(imp, "github.com/smacker/go-tree-sitter/"), "package %s imports %s", p.path, imp)
		}
	}
}

// Only internal/spdxlicense reads SPDX license expressions. It wraps
// dry/policy/spdxlicense, which the cloud policy also uses. A second reader
// would compare licenses with other rules, such as a deprecated id or an
// or-later term.
func TestOnlySPDXLicenseReadsSPDX(t *testing.T) {
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || under(p.path, module+"/internal/spdxlicense") {
			continue
		}
		for _, imp := range p.imports {
			assert.False(t, under(imp, "github.com/github/go-spdx"), "package %s imports %s", p.path, imp)
			assert.False(t, under(imp, "github.com/safedep/dry/policy/spdxlicense"), "package %s imports %s: use internal/spdxlicense", p.path, imp)
		}
	}
}

// pluginListAllowed are the only packages that import both the control
// plugins and the sinks. A package that imports both usually lists every
// plugin by hand, and that list goes stale. Read internal/plugins/builtin
// in its place. The runner builds a scan, so it needs both.
var pluginListAllowed = []string{
	module + "/internal/plugins/builtin",
	module + "/internal/runner",
}

func TestOneListOfBuiltinPlugins(t *testing.T) {
	controls, sinks := module+"/internal/plugins/controls", module+"/internal/plugins/sinks"
	for _, p := range listPackages(t) {
		if isLegacy(p.path) || slices.Contains(pluginListAllowed, p.path) {
			continue
		}
		assert.False(t, slices.Contains(p.imports, controls) && slices.Contains(p.imports, sinks),
			"package %s imports the controls and the sinks: read the plugin list from internal/plugins/builtin", p.path)
	}
}

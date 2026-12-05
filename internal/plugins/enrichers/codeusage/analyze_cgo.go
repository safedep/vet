//go:build cgo

package codeusage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/safedep/code/core"
	"github.com/safedep/code/fileindex"
	"github.com/safedep/code/fileindex/store/localdbstore"
	"github.com/safedep/code/fs"
	"github.com/safedep/code/lang"
	"github.com/safedep/code/plugin/callgraph"
	"github.com/safedep/code/plugin/depsusage"
	"github.com/safedep/code/plugin/indexer"
	"github.com/safedep/dry/localdb"
	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/model"
)

// skipPatterns match the paths under root that vet does not analyze. They
// look only below root, so a target such as /ci/build/app keeps its code,
// and they take both path separators for Windows.
func skipPatterns(root string) []*regexp.Regexp {
	const sep = `[\\/]`
	names := strings.Join(regexpQuoted(skippedDirs), "|")
	rootNames := strings.Join(regexpQuoted(skippedRootDirs), "|")
	return []*regexp.Regexp{
		regexp.MustCompile(`^` + regexp.QuoteMeta(root) + sep + `(?:.*` + sep + `)?(?:` + names + `)(?:` + sep + `|$)`),
		regexp.MustCompile(`^` + regexp.QuoteMeta(root) + sep + `(?:` + rootNames + `)(?:` + sep + `|$)`),
		bundledFile,
	}
}

func regexpQuoted(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = regexp.QuoteMeta(n)
	}
	return out
}

// newAnalyzer returns the analyzer that indexes the source files with
// tree-sitter, which needs CGO. With a cache, the index and the analysis of
// each file stay in cache.db, so a later scan parses only the changed files.
func newAnalyzer(o Options) Analyzer {
	return func(ctx context.Context, dir string) (Analysis, error) {
		return analyzeDir(ctx, dir, o.Cache)
	}
}

func analyzeDir(ctx context.Context, dir string, cache localdb.Manager) (Analysis, error) {
	fileAnalysis, err := newFilePlugin()
	if err != nil {
		return Analysis{}, err
	}
	langs, err := lang.AllLanguages()
	if err != nil {
		return Analysis{}, err
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return Analysis{}, err
	}
	fileSystem, err := fs.NewLocalFileSystem(fs.LocalFileSystemConfig{AppDirectories: []string{root}, ExcludePatterns: skipPatterns(root)})
	if err != nil {
		return Analysis{}, err
	}
	opts := indexer.Options{Languages: langs, Plugins: []core.Plugin{fileAnalysis}}
	if cache != nil {
		// A broken cache.db costs time, not the code usage.
		if opts.Store, err = localdbstore.New(ctx, cache); err != nil {
			log.Warnf("code index: %v. vet parses every file", err)
			opts.Store = nil
		}
	}
	ix, err := indexer.New(opts)
	if err != nil {
		return Analysis{}, err
	}
	res, runErr := ix.Run(ctx, fileSystem)
	if res == nil {
		return Analysis{}, fmt.Errorf("code analysis: %w", runErr)
	}
	out := Analysis{Usage: fileAnalysis.usage, Matches: fileAnalysis.matches, Files: make(map[string]fileindex.FileStatus, len(res.Files))}
	out.Reach = newReacher(root, langs, opts.Store, res)
	out.Usage = append(out.Usage, unusedGoImports(out.Usage, res.Indexes)...)
	importLines(out.Usage, res.Indexes)
	out.DynamicImports = dynamicImports(res.Indexes)
	out.Calls = externalCalls(res.Indexes)
	out.Dynamic = dynamicSites(res.Indexes)
	out.Languages, out.Unread = map[string]bool{}, map[string]bool{}
	for f, st := range res.Files {
		out.Files[f] = st
		out.Languages[languageOf(f)] = true
		if st == fileindex.FileFailed || st == fileindex.FileTruncated {
			out.Unread[languageOf(f)] = true
		}
	}
	for _, f := range res.Report.Failed {
		// The indexer marks a file that the budget cut in the plugin as
		// indexed, because its index is complete. Its usage is not.
		if errors.Is(f.Err, context.DeadlineExceeded) || errors.Is(f.Err, context.Canceled) {
			out.Files[f.File] = fileindex.FileMissing
			continue
		}
		out.Failed = append(out.Failed, FileFailure{FilePath: f.File, Stage: string(f.Stage), Err: f.Err.Error()})
		out.Unread[languageOf(f.File)] = true
	}
	if runErr != nil {
		return out, fmt.Errorf("code analysis: %w", runErr)
	}
	return out, nil
}

// importLines moves the line of each usage evidence to the import of its
// module. The usage plugin gives the line of the first use, but a person
// looks for the import.
func importLines(evs []Evidence, indexes []*fileindex.Index) {
	lines := map[string]map[string]int{}
	for _, ix := range indexes {
		for _, imp := range ix.Imports {
			if lines[ix.Path] == nil {
				lines[ix.Path] = map[string]int{}
			}
			if l, ok := lines[ix.Path][imp.Module]; !ok || imp.Line < l {
				lines[ix.Path][imp.Module] = imp.Line
			}
		}
	}
	for i, ev := range evs {
		if l, ok := lines[ev.FilePath][ev.ModuleName]; ok {
			evs[i].Line = uint(l)
		}
	}
}

// unusedGoImports returns an evidence for each Go import that no use
// evidence names. The usage plugin finds a use, and a file that names a
// package only in a type, as var t *html.Tokenizer, has no use. Go builds
// the package in all the same, so the package must not read as unused.
func unusedGoImports(evs []Evidence, indexes []*fileindex.Index) []Evidence {
	seen := map[[2]string]bool{}
	for _, ev := range evs {
		seen[[2]string{ev.FilePath, ev.ModuleName}] = true
	}
	var out []Evidence
	for _, ix := range indexes {
		if ix.Language != core.LanguageCodeGo {
			continue
		}
		for _, imp := range ix.Imports {
			k := [2]string{ix.Path, imp.Module}
			if imp.Kind != fileindex.ImportStatic || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Evidence{PackageHint: imp.Module, ModuleName: imp.Module, Language: string(ix.Language), FilePath: ix.Path, Line: uint(imp.Line)})
		}
	}
	return out
}

// dynamicImports returns the languages of the files that import a module
// by a computed name, as import(name) or importlib.import_module(name).
func dynamicImports(indexes []*fileindex.Index) map[string]bool {
	out := map[string]bool{}
	for _, ix := range indexes {
		if slices.ContainsFunc(ix.Imports, func(imp fileindex.Import) bool { return imp.Kind == fileindex.ImportDynamicComputed }) {
			out[string(ix.Language)] = true
		}
	}
	return out
}

// externalCalls returns the calls of each file into an imported module.
// The module is the import whose namespace is the longest start of the call
// target. A bare name that no import binds names no module, so it is not a
// call into a package.
func externalCalls(indexes []*fileindex.Index) []ExternalCall {
	var out []ExternalCall
	for _, ix := range indexes {
		for _, c := range ix.ExternalCalls() {
			targets := c.Targets
			if len(targets) == 0 {
				targets = []string{c.Callee}
			}
			for _, target := range targets {
				if mod := importOf(ix.Imports, target); mod != "" {
					out = append(out, ExternalCall{FilePath: ix.Path, Line: c.Line, Language: string(ix.Language), Callee: target, Module: mod})
					break
				}
			}
		}
	}
	return out
}

func importOf(imports []fileindex.Import, target string) string {
	best, module := "", ""
	for _, imp := range imports {
		ns := imp.Namespace
		if ns == "" || len(ns) <= len(best) {
			continue
		}
		if target == ns || strings.HasPrefix(target, ns+fileindex.Separator) {
			best, module = ns, imp.Module
		}
	}
	return module
}

func dynamicSites(indexes []*fileindex.Index) []model.DynamicSite {
	var out []model.DynamicSite
	for _, ix := range indexes {
		for _, f := range ix.DynamicSites() {
			out = append(out, model.DynamicSite{File: ix.Path, Line: f.Line, Kind: string(f.Kind)})
		}
	}
	return out
}

// filePlugin is the analysis of one file that the indexer caches: the usage
// evidence of depsusage and the signature matches on the call graph. The
// indexer runs it on one goroutine, so it needs no lock.
type filePlugin struct {
	usagePlugin core.TreePlugin
	graphPlugin graphAnalyzer
	version     string
	languages   []core.LanguageCode
	blocks      cryptoBlocks

	file    fileResult
	usage   []Evidence
	matches []Match
}

// fileResult is the stored artifact of one file.
type fileResult struct {
	Usage   []Evidence `json:"usage,omitempty"`
	Matches []Match    `json:"matches,omitempty"`
}

var _ indexer.GraphPlugin = (*filePlugin)(nil)

// graphAnalyzer is the call graph plugin, which also takes the call graph
// that the indexer built for the index.
type graphAnalyzer interface {
	core.TreePlugin
	AnalyzeGraph(ctx context.Context, cg *callgraph.CallGraph) error
}

func newFilePlugin() (*filePlugin, error) {
	set, err := loadSignatures()
	if err != nil {
		return nil, err
	}
	hash, err := signaturesHash()
	if err != nil {
		return nil, err
	}
	matcher, err := newSignatureMatcher(set)
	if err != nil {
		return nil, err
	}
	p := &filePlugin{version: Version + "-" + hash + "-" + codeModuleVersion(), blocks: set.blocks}
	p.usagePlugin = depsusage.NewDependencyUsagePlugin(func(_ context.Context, ev *depsusage.UsageEvidence) error {
		p.file.Usage = append(p.file.Usage, Evidence{
			PackageHint: ev.PackageHint, ModuleName: ev.ModuleName, Language: languageOf(ev.FilePath), FilePath: ev.FilePath, Line: ev.Line,
		})
		return nil
	})
	p.graphPlugin = callgraph.NewCallGraphPlugin(func(_ context.Context, cg *callgraph.CallGraph) error {
		ms, err := matches(matcher, cg)
		p.file.Matches = append(p.file.Matches, ms...)
		return err
	})
	p.languages = slices.Compact(slices.Sorted(slices.Values(append(p.usagePlugin.SupportedLanguages(), p.graphPlugin.SupportedLanguages()...))))
	return p, nil
}

// codeModuleVersion is the version of safedep/code in this build. A new
// release can change what depsusage and the call graph find in a file
// without a change of fileindex.Version, so the artifact key holds it. A
// binary with no build information gets "unknown". A local replace
// keys by its path only, so a developer clears the cache after an edit.
func codeModuleVersion() string {
	info, _ := debug.ReadBuildInfo()
	return moduleVersion(info, "github.com/safedep/code")
}

func moduleVersion(info *debug.BuildInfo, path string) string {
	if info == nil {
		return "unknown"
	}
	for _, m := range info.Deps {
		if m.Path != path {
			continue
		}
		if m.Replace != nil {
			return m.Replace.Path + "@" + m.Replace.Version + m.Replace.Sum
		}
		return m.Version
	}
	return "unknown"
}

func (p *filePlugin) Name() string                            { return "vet-" + Name }
func (p *filePlugin) Version() string                         { return p.version }
func (p *filePlugin) SupportedLanguages() []core.LanguageCode { return p.languages }

// Analyze runs both plugins on the tree. A plugin that fails keeps what the
// other found, and the indexer stores no artifact, so the next scan tries
// the file again.
func (p *filePlugin) Analyze(ctx context.Context, _ core.File, tree core.ParseTree) ([]byte, error) {
	return p.analyze(ctx, tree, nil)
}

// AnalyzeGraph is Analyze with the call graph of the index. The indexer
// runs the plugin on one goroutine, so a second build of the graph there
// set the pace of the whole index.
func (p *filePlugin) AnalyzeGraph(ctx context.Context, _ core.File, tree core.ParseTree, cg *callgraph.CallGraph) ([]byte, error) {
	return p.analyze(ctx, tree, cg)
}

// analyze runs both plugins on the tree. The call graph plugin builds the
// graph when cg is nil.
func (p *filePlugin) analyze(ctx context.Context, tree core.ParseTree, cg *callgraph.CallGraph) ([]byte, error) {
	p.file = fileResult{}
	language, err := tree.Language()
	if err != nil {
		return nil, err
	}
	code := language.Meta().Code
	var errs []error
	if slices.Contains(p.usagePlugin.SupportedLanguages(), code) {
		if err := p.usagePlugin.AnalyzeTree(ctx, tree); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.usagePlugin.Name(), err))
		}
	}
	if slices.Contains(p.graphPlugin.SupportedLanguages(), code) {
		if err := p.analyzeGraph(ctx, tree, cg); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.graphPlugin.Name(), err))
		}
	}
	p.file.Usage = firstUses(p.file.Usage)
	markOuterCalls(p.file.Matches, tree.Tree(), p.blocks)
	p.keep(p.file)
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return json.Marshal(p.file)
}

func (p *filePlugin) analyzeGraph(ctx context.Context, tree core.ParseTree, cg *callgraph.CallGraph) error {
	if cg == nil {
		return p.graphPlugin.AnalyzeTree(ctx, tree)
	}
	return p.graphPlugin.AnalyzeGraph(ctx, cg)
}

// firstUses keeps the first use of each module. The enricher needs one
// line for each file and module, and a file can use a module thousands of
// times.
func firstUses(evs []Evidence) []Evidence {
	first := map[Evidence]int{}
	var out []Evidence
	for _, ev := range evs {
		k := ev
		k.Line = 0
		if i, ok := first[k]; ok {
			out[i].Line = min(out[i].Line, ev.Line)
			continue
		}
		first[k] = len(out)
		out = append(out, ev)
	}
	return out
}

// Restore takes the stored artifact of an unchanged file.
func (p *filePlugin) Restore(_ context.Context, _ core.File, data []byte) error {
	var r fileResult
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	p.keep(r)
	return nil
}

func (p *filePlugin) keep(r fileResult) {
	p.usage = append(p.usage, r.Usage...)
	p.matches = append(p.matches, r.Matches...)
}

// matches returns one match for each call that matches a signature in the
// call graph of a file. Two conditions can match one call through two
// receiver types. The call keeps one callee: the callee of the call graph
// when a condition names it, else the smallest.
func matches(sm *signatureMatcher, cg *callgraph.CallGraph) ([]Match, error) {
	results, err := sm.matcher.MatchSignatures(cg)
	if err != nil || len(results) == 0 {
		return nil, err
	}
	type call struct {
		line, column    int
		kind, namespace string
	}
	var out []Match
	var chosen []choice
	for _, r := range results {
		sig := signatureOf(r.MatchedSignature)
		seen := map[call]int{}
		for _, c := range r.MatchedConditions {
			ch := sm.choiceOf(c.Condition)
			for _, ev := range c.Evidences {
				m := Match{
					Signature: sig, FilePath: r.FilePath, Language: string(r.MatchedLanguageCode),
					Line: int(ev.Site.StartLine), Column: int(ev.Site.StartColumn),
					Callee:   matchedCallee(ev, c.Condition.GetValue()),
					Function: functionOf(ev.Caller, cg.FileName),
				}
				if ev.Kind == callgraph.CallLiteral {
					m.Kind = string(ev.Kind)
				}
				var namespace string
				if ev.Callee != nil {
					namespace = ev.Callee.Namespace
				}
				k := call{m.Line, m.Column, m.Kind, namespace}
				i, ok := seen[k]
				if !ok {
					sm.capture(&m, ch, ev.Arguments)
					seen[k] = len(out)
					out = append(out, m)
					chosen = append(chosen, ch)
					continue
				}
				if prev := out[i].Callee; prev != namespace && (m.Callee == namespace || m.Callee < prev) {
					out[i].Callee = m.Callee
				}
				if ch.better(chosen[i]) {
					sm.capture(&out[i], ch, ev.Arguments)
					chosen[i] = ch
				}
			}
		}
	}
	return out, nil
}

// matchedCallee returns the callee of a matched call. A Java call on an
// object of a declared type, as g.initialize(2048) after KeyPairGenerator g,
// gives <type>//<method>, as java//security//KeyPairGenerator//initialize.
// A callee that the condition names stays as it is.
func matchedCallee(ev callgraph.MatchedEvidence, condition string) string {
	if ev.Callee == nil {
		return ""
	}
	if len(ev.ReceiverTypes) == 0 {
		return ev.Callee.Namespace
	}
	const sep = "//"
	want := strings.ReplaceAll(condition, ".", sep)
	prefix, wildcard := strings.CutSuffix(want, sep+"*")
	named := func(callee string) bool {
		return callee == want || wildcard && strings.HasPrefix(callee, prefix+sep)
	}
	if named(ev.Callee.Namespace) {
		return ev.Callee.Namespace
	}
	method := ev.Callee.Namespace
	if i := strings.LastIndex(method, sep); i >= 0 {
		method = method[i+len(sep):]
	}
	// The first type that the condition names wins.
	// If no type matches, the first type that the call graph lists wins.
	for _, typ := range ev.ReceiverTypes {
		if callee := typ + sep + method; named(callee) {
			return callee
		}
	}
	return ev.ReceiverTypes[0] + sep + method
}

func languageOf(file string) string {
	if l, ok := lang.ResolveLanguageFromPath(file); ok {
		return string(l.Meta().Code)
	}
	return ""
}

// Available reports that this build has code analysis.
func Available() bool { return true }

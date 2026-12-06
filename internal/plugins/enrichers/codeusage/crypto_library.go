package codeusage

import (
	"slices"
	"strings"

	"github.com/safedep/vet/v2/report"
)

// pythonStdlibCrypto are the crypto modules of the Python standard library.
var pythonStdlibCrypto = []string{"hashlib", "hmac", "ssl", "secrets"}

// stdlibModule reports whether a module of a language is in its standard
// library.
func stdlibModule(language, mod string) bool {
	switch language {
	case "go":
		first, _, _ := strings.Cut(mod, "/")
		return !strings.Contains(first, ".")
	case "java", "kotlin":
		return strings.HasPrefix(mod, "java.") || strings.HasPrefix(mod, "javax.")
	case "javascript", "typescript":
		return mod == "crypto" || mod == "node:crypto"
	case "python":
		root, _, _ := strings.Cut(mod, ".")
		return slices.Contains(pythonStdlibCrypto, root)
	}
	return false
}

// libraryOf returns the library of a module: the raw name and version of
// the package of the scan that provides it, or the name alone for a
// package with no version, "stdlib", or the module name.
func (e *Enricher) libraryOf(language, mod string) string {
	m := module{Language: language, Hint: e.hints[module{Language: language, Name: mod}], Name: mod}
	for _, p := range e.pkgs {
		if e.provider.provides(p.ID, m) {
			return strings.TrimSpace(p.ID.RawName() + " " + p.ID.RawVersion())
		}
	}
	if stdlibModule(language, mod) {
		return "stdlib"
	}
	return mod
}

// setLibraries sets the library of each crypto asset. A match joins the
// external call of its file, line and callee to get its module. An asset
// with two or more libraries lists them in name order.
func (e *Enricher) setLibraries(caps map[string]*report.Capability) {
	type site struct {
		file   string
		line   int
		callee string
	}
	modules := map[site]ExternalCall{}
	for _, c := range e.calls {
		modules[site{c.FilePath, c.Line, c.Callee}] = c
	}
	type mod struct{ language, name string }
	known := map[mod]string{}
	libraryOf := func(language, name string) string {
		lib, ok := known[mod{language, name}]
		if !ok {
			lib = e.libraryOf(language, name)
			known[mod{language, name}] = lib
		}
		return lib
	}
	for _, c := range caps {
		for i := range c.CryptoAssets {
			a := &c.CryptoAssets[i]
			var libs []string
			for _, o := range a.Occurrences {
				call, ok := modules[site{o.File, o.Line, o.Callee}]
				if !ok {
					continue
				}
				if lib := libraryOf(call.Language, call.Module); !slices.Contains(libs, lib) {
					libs = append(libs, lib)
				}
			}
			slices.Sort(libs)
			a.Library = strings.Join(libs, ", ")
		}
	}
}

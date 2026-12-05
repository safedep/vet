package archtest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	cryptoPkgs    = module + "/internal/crypto"
	cryptoControl = module + "/internal/plugins/controls/crypto"
	codeusage     = module + "/internal/plugins/enrichers/codeusage"
)

// cryptoAllowed are the vet packages that each package under
// internal/crypto may import. names is pure data. rules and use read
// only names, so a crypto rule or a crypto use check cannot build a
// finding or read the target.
var cryptoAllowed = map[string][]string{
	cryptoPkgs + "/names": {},
	cryptoPkgs + "/rules": {cryptoPkgs + "/names"},
	cryptoPkgs + "/use":   {cryptoPkgs + "/names"},
}

// cryptoBanned are the imports of no package under internal/crypto: the
// network, the file system and the plugin API. The rules package reads
// its YAML through embed only.
var cryptoBanned = []string{
	"net",
	"os",
	"os/exec",
	"io/fs",
	"github.com/safedep/code",
	module + "/finding",
	module + "/plugin",
	module + "/report",
	module + "/internal/plugins",
}

func TestCryptoLayers(t *testing.T) {
	for _, p := range listPackages(t) {
		if under(p.path, cryptoPkgs) {
			allowed, ok := cryptoAllowed[p.path]
			assert.True(t, ok, "package %s is not in cryptoAllowed: add its import rule", p.path)
			for _, imp := range p.imports {
				assert.False(t, underAny(imp, cryptoBanned), "package %s imports %s: a crypto package is pure data and pure functions", p.path, imp)
				if under(imp, module) {
					assert.Contains(t, allowed, imp, "package %s imports %s: it may import only %v from vet", p.path, imp, allowed)
				}
			}
		}
		if under(p.path, cryptoControl) {
			for _, imp := range p.imports {
				if under(imp, cryptoPkgs) {
					assert.Contains(t, []string{cryptoPkgs + "/rules", cryptoPkgs + "/use"}, imp, "package %s imports %s: the crypto control reads only rules and use", p.path, imp)
				}
			}
		}
		if p.path != codeusage && !under(p.path, cryptoControl) && !under(p.path, cryptoPkgs) {
			assert.NotContains(t, p.imports, cryptoPkgs+"/rules", "package %s imports the crypto rules: only codeusage and the crypto control judge a crypto asset", p.path)
		}
	}
}

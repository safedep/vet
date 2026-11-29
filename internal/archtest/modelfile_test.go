package archtest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	modelfile    = module + "/internal/plugins/internal/modelfile"
	modelControl = module + "/internal/plugins/controls/model"
)

// modelfileBanned are the imports that no package of the model check SDK
// has. A view, a splitter and a check read the bytes of a part that they
// are given. They never fetch more, never run a program, and never build a
// finding or a control info, so a check cannot set a severity or the
// attack flag. internal/modelhub is the model hub client of a later change.
var modelfileBanned = []string{
	"net",
	"os/exec",
	"plugin",
	module + "/finding",
	module + "/plugin",
	module + "/internal/plugins/controls",
	module + "/internal/plugins/enrichers",
	module + "/internal/modelhub",
}

// modelfileBannedDeps are the packages that no package of the model check
// SDK depends on, also through a library: the packages that run a program
// or a template.
var modelfileBannedDeps = []string{"os/exec", "text/template", "html/template"}

func TestModelChecksStayInsideTheirLayer(t *testing.T) {
	for _, p := range listPackages(t) {
		if !under(p.path, modelfile) {
			continue
		}
		for _, imp := range p.imports {
			assert.False(t, underAny(imp, modelfileBanned), "package %s imports %s: a model view, splitter or check reads only the bytes of its parts", p.path, imp)
		}
		for _, d := range p.deps {
			assert.NotContains(t, modelfileBannedDeps, d, "package %s depends on %s: a model view, splitter or check never runs what it reads", p.path, d)
		}
	}
}

// TestModelChecksReadNoFiles keeps the file system in the artifact
// package. A check, a view and a splitter read a part through the read
// budget, so a check cannot read a weights file whole or a file outside
// the model. scan takes a file system only to give it to artifact.Local.
func TestModelChecksReadNoFiles(t *testing.T) {
	for _, p := range listPackages(t) {
		if !under(p.path, modelfile) || under(p.path, modelfile+"/artifact") || p.path == modelfile+"/scan" {
			continue
		}
		for _, imp := range p.imports {
			assert.False(t, imp == "os" || imp == "io/fs", "package %s imports %s: open a model file with artifact.Local", p.path, imp)
		}
	}
}

// templateRunners are the standard packages that execute a template. vet
// parses the chat template of a model with text/template/parse and never
// renders it, because a template of a target can run code in a renderer.
var templateRunners = []string{"text/template", "html/template"}

func TestNoPackageRunsATemplate(t *testing.T) {
	for _, p := range listPackages(t) {
		for _, imp := range p.imports {
			assert.NotContains(t, templateRunners, imp, "package %s imports %s: parse a template with text/template/parse", p.path, imp)
		}
	}
}

// modelControlAllowed are the packages of the model check SDK that the
// model control imports. The control maps signals to findings, and scan
// reads the file. A view, a splitter or the artifact package that it
// imports would let it read bytes past the checks.
var modelControlAllowed = []string{
	modelfile + "/artifact",
	modelfile + "/check",
	modelfile + "/checks",
	modelfile + "/scan",
}

// controlsBanned are the imports of no control: a control reads the
// signals and the data of the scan, never bytes from the network.
var controlsBanned = []string{"net/http", "google.golang.org/grpc", module + "/internal/modelhub"}

func TestControlsReadNoNetwork(t *testing.T) {
	for _, p := range listPackages(t) {
		if !under(p.path, module+"/internal/plugins/controls") {
			continue
		}
		for _, imp := range p.imports {
			assert.False(t, underAny(imp, controlsBanned), "package %s imports %s: a control reads no bytes from the network", p.path, imp)
			if under(p.path, modelControl) && under(imp, modelfile) {
				assert.Contains(t, modelControlAllowed, imp, "package %s imports %s: the model control reads signals, not views", p.path, imp)
			}
		}
	}
}

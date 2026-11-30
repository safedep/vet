package checks

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/container"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/pickle"
)

// unsafePickleVersion is the version of the grading code of the check, and
// of the container view that gives the check its pickle streams. It is 6
// since the pickle view reads each pickle record of the storages and the
// tensors members of a legacy torch tar.
// The check version is this version times 1000 plus pickleGlobalsVersion,
// so a change to the code and a change to the lists each give a new check
// version, and the two never give the same one while the lists stay under
// 1000 versions.
const unsafePickleVersion = 6

var unsafePickle = check.Check{
	Info: check.Info{
		ID:    "unsafe-pickle",
		Title: "Pickle that runs code when a loader reads it",
		Description: "A pickle stream in a model file imports a global that runs code, builds a global at load time, or calls an attribute that it fetched at load time. " +
			"pickle, torch.load, joblib and numpy run such a stream when they load the file. " +
			"A stream that breaks after such a call is built to evade a scanner that stops at the error. " +
			"A global that vet does not know, a method that the stream fetches with getattr, and a stream that does not end each give a finding, because vet cannot show that the file is safe. " +
			"vet reads the opcodes and never unpickles the file. MITRE ATLAS AML.T0011.000, MITRE ATT&CK T1059.006.",
		Remediation: "Do not load the file. Get the model in the safetensors format from its publisher, or load it with torch.load(weights_only=True) after you read what the finding names.",
		Technique:   "unsafe-pickle",
		MaxGrade:    check.RunsCode,
	},
	Formats: []artifact.Format{artifact.FormatPickle},
	Version: unsafePickleVersion*1000 + pickleGlobalsVersion,
	Run:     runUnsafePickle,
}

func runUnsafePickle(in *check.Input) ([]check.Signal, error) {
	// A part that a file name calls a pickle can hold a wrapper or a zip.
	// The container check and the split read those.
	if a, err := container.Of(in.Views, in.Part); err == nil && a.Container() {
		return nil, nil
	}
	an, err := pickle.Of(in.Views, in.Part)
	if err != nil {
		return nil, err
	}
	g := &grader{}
	for _, s := range an.Streams {
		g.stream(s, "", -1)
	}
	if an.Problem != nil {
		g.errs = append(g.errs, an.Problem)
	}
	return g.signals, errors.Join(g.errs...)
}

// grader turns the records of the pickle view into signals.
type grader struct {
	signals []check.Signal
	errs    []error
}

var callOps = []string{"REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ", "INST"}

// stream grades one stream. A nested stream has the loader that reads it
// in via, and the offset of the loader call in at, because its own offsets
// count from the start of the bytes that the loader reads.
func (g *grader) stream(s *pickle.Stream, via string, at int64) bool {
	where := ""
	if via != "" {
		where = " in the pickle that " + via + " reads"
	}
	off := func(o int64) int64 {
		if at >= 0 {
			return at
		}
		return o
	}
	called := map[string]pickle.Call{}
	for _, c := range s.Calls {
		if c.Callee != nil && slices.Contains(callOps, c.Op) {
			if _, ok := called[c.Callee.String()]; !ok {
				called[c.Callee.String()] = c
			}
		}
	}
	runs := false
	var unknown []string
	unknownAt := int64(-1)
	seen := map[string]bool{}
	for _, i := range s.Imports {
		k := i.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		c, isCalled := called[k]
		switch {
		case i.Dynamic:
			runs = true
			g.add(check.RunsCode, check.Structural, off(i.Offset), k,
				fmt.Sprintf("The pickle stream builds a global at load time from %s%s", i.Origin, where), k)
		case strongGlobal(i.Ref):
			runs = true
			title, visible := "The pickle stream imports "+k+where+", which runs code", k
			if isCalled {
				title, visible = "The pickle stream imports "+k+" and calls it on load"+where, k+c.Args
			}
			g.add(check.RunsCode, check.Structural, off(i.Offset), k, title, visible)
		case knownGlobal(i.Ref), pickleConditional[k] && isCalled:
		default:
			unknown = append(unknown, k)
			if unknownAt < 0 {
				unknownAt = off(i.Offset)
			}
		}
	}
	for _, c := range s.Calls {
		if slices.Contains(callOps, c.Op) && g.call(c, off(c.Offset), where) {
			runs = true
		}
	}
	if len(unknown) > 0 {
		visible := strings.Join(unknown[:min(len(unknown), 10)], ", ")
		if len(unknown) > 10 {
			visible += fmt.Sprintf(" and %d more", len(unknown)-10)
		}
		g.add(check.Unknown, check.Heuristic, unknownAt, "unknown-globals",
			fmt.Sprintf("The pickle stream imports %s that vet does not know%s", plural(len(unknown), "global"), where), visible)
	}
	if s.Truncated {
		g.errs = append(g.errs, fmt.Errorf("the pickle stream at %d has more distinct imports and calls than vet keeps", s.Offset))
	}
	for _, n := range s.Nested {
		if g.stream(n.Stream, n.Loader, off(n.CallOffset)) {
			runs = true
		}
	}
	if !s.Complete {
		g.broken(s, runs, off(s.End), where)
	}
	return runs
}

// call grades a call that the imports do not cover: a getattr, and a
// call of a value that is not a global. It reports whether the call runs
// code.
func (g *grader) call(c pickle.Call, off int64, where string) bool {
	switch {
	case c.Callee != nil && c.Callee.Name == "getattr" && pickleConditional[c.Callee.String()]:
		ref := "a value"
		if len(c.ArgRefs) > 0 {
			ref = c.ArgRefs[0].String()
		}
		name := strings.Join(c.ArgStrs, ", ")
		key := "getattr:" + ref + "." + name
		if gadget(c) {
			g.add(check.RunsCode, check.Structural, off, key,
				fmt.Sprintf("The pickle stream fetches %s of %s with getattr%s, which can run code", name, ref, where), "getattr"+c.Args)
			return true
		}
		g.add(check.Unknown, check.Heuristic, off, key,
			fmt.Sprintf("The pickle stream fetches the method %s of %s with getattr%s", name, ref, where), "getattr"+c.Args)
	case c.Callee == nil:
		if r := c.Root; r != nil && !strongGlobal(*r) && !pickleConditional[r.String()] && (pickleAllowed[r.String()] || pickleTypeLoaders[r.String()]) {
			g.add(check.Unknown, check.Heuristic, off, "call:"+c.Indirect,
				fmt.Sprintf("The pickle stream calls the result of %s%s", r, where), c.Indirect+c.Args)
			return false
		}
		g.add(check.RunsCode, check.Structural, off, "call:"+c.Indirect,
			"The pickle stream calls a value that it fetched at load time"+where, c.Indirect+c.Args)
		return true
	}
	return false
}

// gadget reports whether a getattr call fetches more than a method: a
// name that is private or that runs code, a value that the stream builds,
// or an attribute of a global that runs code.
func gadget(c pickle.Call) bool {
	if c.ArgDynamic || len(c.ArgStrs) != 1 || len(c.ArgRefs) != 1 {
		return true
	}
	name := c.ArgStrs[0]
	return strings.HasPrefix(name, "_") || pickleSensitiveAttrs[name] || !identifier(name) || strongGlobal(c.ArgRefs[0])
}

func identifier(s string) bool {
	for i, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}

// broken grades a stream that does not end at STOP. The unpickler runs
// each call before the break, so a break after a call that runs code is
// built to evade a scanner that stops at the error. A budget error leaves
// the part partly checked instead.
func (g *grader) broken(s *pickle.Stream, runs bool, off int64, where string) {
	var be *artifact.BudgetError
	if errors.As(s.Err, &be) {
		g.errs = append(g.errs, s.Err)
		return
	}
	if runs {
		g.add(check.Evasive, check.Structural, off, "broken-stream",
			"The pickle stream breaks after it runs code"+where+", so a scanner that stops at the error misses the payload", s.Err.Error())
		return
	}
	g.add(check.Unknown, check.Structural, off, "incomplete-stream",
		"The pickle stream does not end at STOP"+where+", so vet cannot show that the rest is safe", s.Err.Error())
}

func (g *grader) add(grade check.Grade, proof check.Proof, off int64, key, title, visible string) {
	g.signals = append(g.signals, check.Signal{
		At: check.At{Offset: off, HasOffset: off >= 0, Key: key}, Title: title, Visible: visible, Grade: grade, Proof: proof,
	})
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

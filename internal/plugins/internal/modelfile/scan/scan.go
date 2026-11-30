// Package scan runs the model checks on an artifact: it splits the parts,
// runs each check on the parts that it accepts, and collects the signals.
// A check that fails, a part that does not split, the budget or a cancel
// leaves the result partly checked, never clean.
package scan

import (
	"context"
	"fmt"
	"io/fs"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// Result is the outcome of the checks on one artifact.
type Result struct {
	Signals []check.Signal
	// Diagnostics say what vet could not read or check.
	Diagnostics []string
	// Partial marks a scan that an unread file, the budget, an error or a
	// cancel cut short. A report shows it as partly checked, never as
	// clean.
	Partial bool
	// Unread marks a scan of an artifact with a file that vet could not
	// read at all.
	Unread bool
	Bytes  int64
	Reads  int64
}

// DefaultLimits are the read budget of one model file. They cover the
// headers, the zip central directory and the pickle members of a real
// model, never the weights.
var DefaultLimits = artifact.Limits{Bytes: 256 << 20, Reads: 1 << 16}

// File runs the checks on one model file of a file system, such as the
// target root or the base commit, with the built-in splitters. The caller
// gives the checks, because its control ids come from them. A file that
// fsys does not have gives an error that wraps fs.ErrNotExist.
func File(ctx context.Context, fsys fs.FS, path string, lim artifact.Limits, checks []check.Check) (*Result, error) {
	a, err := artifact.Local(fsys, path)
	if err != nil {
		return nil, err
	}
	res := Run(ctx, view.NewSession(artifact.NewBudget(lim)), a, split.All(), checks)
	return res, a.Close()
}

// Run splits the parts of a with the splitters, runs each check on the
// parts that it accepts, and collects the signals. A check that fails on a
// part leaves the artifact partly checked.
func Run(ctx context.Context, s *view.Session, a *artifact.Artifact, splitters []split.Splitter, checks []check.Check) *Result {
	res := &Result{Diagnostics: slices.Clone(a.Unread), Partial: len(a.Unread) > 0, Unread: len(a.Unread) > 0}
	parts, errs := split.Expand(s, a.Parts, splitters)
	for _, err := range errs {
		res.note(err)
	}
	for _, c := range checks {
		if err := ctx.Err(); err != nil {
			res.note(err)
			break
		}
		if c.Scope == check.PerArtifact {
			res.run(c, &check.Input{Views: s, Parts: parts})
			continue
		}
		for _, p := range parts {
			if c.Accepts(p) {
				res.run(c, &check.Input{Views: s, Part: p, Parts: parts})
			}
		}
	}
	res.Bytes, res.Reads = s.Budget.Used(), s.Budget.Reads()
	return res
}

func (r *Result) run(c check.Check, in *check.Input) {
	sigs, err := safeRun(c, in)
	if err != nil {
		r.note(fmt.Errorf("%s on %s: %w", c.Info.ID, where(in), err))
	}
	for _, sg := range sigs {
		if !sg.Grade.Within(c.Info.MaxGrade) {
			r.note(fmt.Errorf("%s on %s: a signal has the grade %q, not one up to %s", c.Info.ID, where(in), sg.Grade, c.Info.MaxGrade))
			continue
		}
		sg.Check, sg.Technique = c.Info.ID, c.Info.Technique
		sg.FileOffset = -1
		if sg.Origin.Path == "" && in.Part != nil {
			sg.Origin = in.Part.Origin
			if sg.At.HasOffset {
				sg.FileOffset = in.Part.FileOffset(sg.At.Offset)
			}
		}
		if sg.Proof == "" {
			sg.Proof = check.Heuristic
		}
		r.Signals = append(r.Signals, sg)
	}
}

func where(in *check.Input) string {
	if in.Part == nil {
		return "the artifact"
	}
	return in.Part.Ref()
}

// safeRun runs a check and turns a panic into an error. A view parses
// hostile bytes, and a bug in one must not stop the scan of the other
// files.
func safeRun(c check.Check, in *check.Input) (sigs []check.Signal, err error) {
	defer func() {
		if v := recover(); v != nil {
			sigs, err = nil, fmt.Errorf("the check stopped: %v", v)
		}
	}()
	return c.Run(in)
}

func (r *Result) note(err error) {
	r.Partial = true
	r.Diagnostics = append(r.Diagnostics, err.Error())
}

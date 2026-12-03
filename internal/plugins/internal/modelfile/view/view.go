// Package view gives the parsed views of the parts of one model artifact. A
// Session builds each view of a part once and shares it with the split step
// and every check. Each view is a sub-package, such as view/gguf, that
// declares one View and its accessor:
//
//	var header = view.New("gguf", applies, parse)
//
//	// Of returns the GGUF view of a part.
//	func Of(s *view.Session, p *artifact.Part) (*File, error) { return header.Of(s, p) }
//
// A view parses the bytes that it is given. It never runs them, never
// fetches more and never allocates what a file claims.
package view

import (
	"errors"
	"fmt"
	"sync"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// ErrNotApplicable is a view of a part of another kind or format.
var ErrNotApplicable = errors.New("the view does not apply to the part")

// Session holds the views of the parts of one artifact and the budget that
// their reads charge.
type Session struct {
	Budget *artifact.Budget
	mu     sync.Mutex
	memo   map[memoKey]*entry
	builds map[string]int
}

type memoKey struct {
	part *artifact.Part
	view any
}

type entry struct {
	once sync.Once
	v    any
	err  error
}

// NewSession returns a session on a budget.
func NewSession(b *artifact.Budget) *Session {
	return &Session{Budget: b, memo: map[memoKey]*entry{}, builds: map[string]int{}}
}

// Builds is how many times the session built the view with the name. A test
// reads it to show that each view of a part is built once.
func (s *Session) Builds(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.builds[name]
}

// View is one parsed view of a part, such as the GGUF header.
type View[T any] struct {
	name    string
	applies func(*artifact.Part) bool
	parse   func(*artifact.Blob) (T, error)
}

// New returns a view. applies selects the parts that it reads, and parse
// builds it from the bytes of a part.
func New[T any](name string, applies func(*artifact.Part) bool, parse func(*artifact.Blob) (T, error)) *View[T] {
	return &View[T]{name: name, applies: applies, parse: parse}
}

// Of returns the view of a part, built once in the session. A part that the
// view does not apply to gives ErrNotApplicable. A failed build gives the
// same error on each call.
func (v *View[T]) Of(s *Session, p *artifact.Part) (T, error) {
	var zero T
	if !v.applies(p) {
		return zero, ErrNotApplicable
	}
	s.mu.Lock()
	k := memoKey{p, v}
	e, ok := s.memo[k]
	if !ok {
		e = &entry{}
		s.memo[k] = e
	}
	s.mu.Unlock()
	e.once.Do(func() {
		s.mu.Lock()
		s.builds[v.name]++
		s.mu.Unlock()
		b, err := p.Open(s.Budget)
		if err != nil {
			e.err = err
			return
		}
		e.v, e.err = v.parse(b)
	})
	if e.err != nil {
		return zero, fmt.Errorf("%s view of %s: %w", v.name, p.Ref(), e.err)
	}
	t, _ := e.v.(T)
	return t, nil
}

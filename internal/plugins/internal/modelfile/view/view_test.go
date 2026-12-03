package view

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

func gguf(p *artifact.Part) bool { return p.Format == artifact.FormatGGUF }

func TestViewIsBuiltOncePerPart(t *testing.T) {
	head := New("head", gguf, func(b *artifact.Blob) (string, error) {
		buf, err := b.Bytes(16)
		return string(buf), err
	})
	s := NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
	a, b := artifact.Memory("a.gguf", []byte("GGUFa")), artifact.Memory("b.gguf", []byte("GGUFb"))
	for range 3 {
		got, err := head.Of(s, a)
		require.NoError(t, err)
		assert.Equal(t, "GGUFa", got)
	}
	got, err := head.Of(s, b)
	require.NoError(t, err)
	assert.Equal(t, "GGUFb", got)
	assert.Equal(t, 2, s.Builds("head"), "one build for each part")
	assert.Equal(t, int64(10), s.Budget.Used())

	_, err = head.Of(s, artifact.Memory("c.pkl", []byte{0x80, 0x02}))
	require.ErrorIs(t, err, ErrNotApplicable)
}

func TestFailedViewKeepsItsError(t *testing.T) {
	bad := errors.New("bad header")
	v := New("bad", gguf, func(*artifact.Blob) (int, error) { return 0, bad })
	s := NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
	p := artifact.Memory("a.gguf", []byte("GGUF"))
	for range 2 {
		_, err := v.Of(s, p)
		require.ErrorIs(t, err, bad)
		assert.ErrorContains(t, err, "bad view of a.gguf")
	}
	assert.Equal(t, 1, s.Builds("bad"))
}

func TestViewsWithOneNameStayApart(t *testing.T) {
	one := New("same", gguf, func(*artifact.Blob) (int, error) { return 1, nil })
	two := New("same", gguf, func(*artifact.Blob) (string, error) { return "two", nil })
	s := NewSession(artifact.NewBudget(artifact.Limits{Bytes: 100, Reads: 10}))
	p := artifact.Memory("a.gguf", []byte("GGUF"))
	n, err := one.Of(s, p)
	require.NoError(t, err)
	str, err := two.Of(s, p)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "two", str)
}

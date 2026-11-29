package checktest

import "strings"

// Pickle returns a protocol 2 pickle stream that imports each global, as
// "module.name" with the name after the last dot, calls it with no
// arguments, and returns a tuple of the results. It builds a model pickle
// from the globals of a real file, so a test can use the globals of a
// real model as a near miss without its bytes.
func Pickle(globals ...string) []byte {
	var b strings.Builder
	b.WriteString("\x80\x02(")
	for _, g := range globals {
		i := strings.LastIndexByte(g, '.')
		b.WriteString("c" + g[:i] + "\n" + g[i+1:] + "\n)R")
	}
	b.WriteString("t.")
	return []byte(b.String())
}

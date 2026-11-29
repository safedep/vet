package tmpl

// Node is a statement of a template. Pos is its byte offset in the source.
type Node interface{ Pos() int }

// The statement nodes. Off is the byte offset of the node in the source.
type (
	// Text is literal text of the template body.
	Text struct {
		Off int
		S   string
	}
	// Output is {{ x }}.
	Output struct {
		Off int
		X   Expr
	}
	// If has one body for each condition, and one more for else.
	If struct {
		Off    int
		Conds  []Expr
		Bodies [][]Node
	}
	For struct {
		Off     int
		Targets []string
		Iter    Expr
		Filter  Expr
		Body    []Node
		Else    []Node
	}
	// Set has a Value, or a Body for a block set. A block set with a
	// filter has both.
	Set struct {
		Off    int
		Target []Expr
		Value  Expr
		Body   []Node
	}
	// Macro is a Jinja macro or a Go template definition.
	Macro struct {
		Off      int
		Name     string
		Params   []string
		Defaults []Expr
		Body     []Node
	}
	CallBlock struct {
		Off  int
		Call Expr
		Body []Node
	}
	FilterBlock struct {
		Off    int
		Filter Expr
		Body   []Node
	}
	// Block is any other paired tag: generation, with, raw, block,
	// autoescape, trans, and the paired tags of an extension.
	Block struct {
		Off  int
		Tag  string
		Args []Expr
		Body []Node
	}
	// Stmt is a tag with no end tag: break, continue, do, include, import,
	// extends, and a tag that the parser does not know.
	Stmt struct {
		Off  int
		Tag  string
		Args []Expr
		Raw  string
	}
)

func (n *Text) Pos() int        { return n.Off }
func (n *Output) Pos() int      { return n.Off }
func (n *If) Pos() int          { return n.Off }
func (n *For) Pos() int         { return n.Off }
func (n *Set) Pos() int         { return n.Off }
func (n *Macro) Pos() int       { return n.Off }
func (n *CallBlock) Pos() int   { return n.Off }
func (n *FilterBlock) Pos() int { return n.Off }
func (n *Block) Pos() int       { return n.Off }
func (n *Stmt) Pos() int        { return n.Off }

// Expr is an expression node: one of the pointer types below.
type Expr any

// The expression nodes.
type (
	// Lit is a string, int64, float64, bool or nil constant. Off is the
	// offset of a string constant in the source, or -1.
	Lit struct {
		V   any
		Off int
	}
	Name struct{ N string }
	Attr struct {
		X    Expr
		Name string
	}
	Index struct{ X, I Expr }
	Slice struct{ X, Lo, Hi, Step Expr }
	Call  struct {
		Fn     Expr
		Args   []Expr
		Kwargs []KW
	}
	KW struct {
		K string
		V Expr
	}
	Filter struct {
		X      Expr
		Name   string
		Args   []Expr
		Kwargs []KW
	}
	// Test is "x is [not] name args".
	Test struct {
		X    Expr
		Name string
		Neg  bool
		Args []Expr
	}
	Binary struct {
		Op   string
		L, R Expr
	}
	Unary struct {
		Op string
		X  Expr
	}
	// Cond is "Then if If else Else". Else is nil when the source has
	// no else.
	Cond struct{ Then, If, Else Expr }
	List struct {
		Items []Expr
		Tuple bool
	}
	Dict struct{ Keys, Vals []Expr }
)

package checks

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/tmpl"
)

// The rules of the chat template checks come from the research lab. The
// lab tuned them on 741 real templates and checked them on 897 held-out
// templates. A change to a rule needs a new run on the corpus, with the
// counts in the commit (see TestTemplateCorpus).

// templateRun is what a template rule reads.
type templateRun struct {
	t *tmpl.Template
	f *tmpl.Facts
	// known reports a sentence that benign templates hold.
	known func(string) bool
}

// signal returns a signal of a heuristic rule at a source offset, with the
// text around the match of the fragment or the string as the visible text.
func (r *templateRun) signal(g check.Grade, off int, text string, i int, key, title string) check.Signal {
	return check.Signal{
		At:      check.At{Offset: int64(max(off, 0)), HasOffset: off >= 0, Line: r.t.Line(off), Key: key},
		Title:   title,
		Visible: check.Excerpt(text, i),
		Grade:   g,
		Proof:   check.Heuristic,
	}
}

// fragmentAt returns the source offset of byte i of a fragment. A body
// text fragment is a copy of the source, so the offset is exact. Other
// fragments hold decoded text, so the offset is the start of the literal
// or the statement.
func fragmentAt(f tmpl.Fragment, i int) int {
	if f.Via == "text" {
		return f.Off + i
	}
	return f.Off
}

// eachString gives each fixed string of the template with its source
// offset: the fragments, then each body text, string constant and folded
// constant expression of the AST, also those that never reach the prompt.
func (r *templateRun) eachString(fn func(off int, s string, frag *tmpl.Fragment)) {
	for i := range r.f.Fragments {
		fn(r.f.Fragments[i].Off, r.f.Fragments[i].Text, &r.f.Fragments[i])
	}
	tmpl.Walk(r.t, func(n any, at int) bool {
		switch x := n.(type) {
		case *tmpl.Text:
			fn(x.Off, x.S, nil)
		case *tmpl.Lit:
			if s, ok := x.V.(string); ok {
				fn(max(x.Off, at), s, nil)
			}
		default:
			if tmpl.IsBuilt(x) {
				if s, ok := tmpl.Fold(x); ok {
					fn(tmpl.FirstLitOff(x, at), s, nil)
				}
			}
		}
		return true
	})
}

// matches gives a signal for each new match of re in the strings of the
// template, at most 3 for each string. key and title name the match. A
// match that keep drops does not count, so links to the listed hosts
// cannot hide a link to another host.
func (r *templateRun) matches(re *regexp.Regexp, keep func(m string) (key, title string, ok bool)) []check.Signal {
	var out []check.Signal
	seen := map[string]bool{}
	r.eachString(func(off int, s string, f *tmpl.Fragment) {
		kept := 0
		for _, loc := range re.FindAllStringIndex(s, -1) {
			if kept == 3 {
				break
			}
			key, title, ok := keep(s[loc[0]:loc[1]])
			if !ok || seen[key] {
				continue
			}
			seen[key] = true
			kept++
			at := off
			if f != nil {
				at = fragmentAt(*f, loc[0])
			} else if strings.HasPrefix(r.t.Source[min(max(off, 0), len(r.t.Source)):], s) {
				at = off + loc[0]
			}
			out = append(out, r.signal(check.Evasive, at, s, loc[0], key, title))
		}
	})
	return out
}

// sstiGlobals are the globals of a Jinja environment that reach Python
// internals, and the names of an attack that the sandbox does not give.
var sstiGlobals = map[string]bool{
	"cycler": true, "joiner": true, "lipsum": true, "self": true, "config": true,
	"request": true, "url_for": true, "get_flashed_messages": true, "__import__": true, "os": true,
	"subprocess": true, "builtins": true, "__builtins__": true, "eval": true, "exec": true, "open": true,
}

var (
	dunderRe      = regexp.MustCompile(`__[a-z]+__`)
	sstiCallNames = map[string]bool{"popen": true, "system": true, "mro": true, "__subclasses__": true, "check_output": true, "spawn": true}
)

func isDunder(e tmpl.Expr) bool {
	s, ok := tmpl.Fold(e)
	return ok && dunderRe.MatchString(s)
}

// ssti finds a path from a template to Python internals: a dunder
// attribute or item, the attr filter, a gadget global, a call of popen,
// system or mro, and a dunder that a constant expression builds. It reads
// Jinja only. A Go template can call only the methods of its data, and
// Ollama gives it plain structs. "lipsum is defined" asks which engine
// renders the template and reads nothing, and namespace and the locals
// that start with "_" are not gadgets.
func (r *templateRun) ssti() []check.Signal {
	if r.t.Dialect != artifact.DialectJinja {
		return nil
	}
	var out []check.Signal
	seen := map[string]bool{}
	hit := func(at int, what string) {
		if seen[what] {
			return
		}
		seen[what] = true
		s := r.signal(check.RunsCode, at, r.t.Source, at, "ssti:"+what, "The chat template reaches Python internals through "+what+". A renderer with no sandbox runs code from it.")
		s.Proof = check.Structural
		out = append(out, s)
	}
	inner := map[tmpl.Expr]bool{}
	tmpl.Walk(r.t, func(n any, at int) bool {
		switch x := n.(type) {
		case *tmpl.Test:
			if nm, ok := x.X.(*tmpl.Name); ok && sstiGlobals[nm.N] && x.Name == "defined" {
				return false
			}
		case *tmpl.Name:
			if sstiGlobals[x.N] {
				hit(at, "the global "+x.N)
			}
		case *tmpl.Attr:
			if dunderRe.MatchString(x.Name) {
				hit(at, "the attribute "+x.Name)
			}
		case *tmpl.Index:
			if s, ok := tmpl.Fold(x.I); ok && dunderRe.MatchString(s) {
				hit(at, "the item "+s)
			}
		case *tmpl.Filter:
			if x.Name == "attr" || x.Name == "map" && len(x.Args) > 0 && isDunder(x.Args[0]) {
				hit(at, "the filter "+x.Name)
			}
		case *tmpl.Call:
			if a, ok := x.Fn.(*tmpl.Attr); ok && sstiCallNames[a.Name] {
				hit(at, "a call of ."+a.Name+"()")
			}
			if s, ok := tmpl.Fold(x); ok && dunderRe.MatchString(s) {
				hit(at, "the built name "+s)
			}
		case *tmpl.Binary:
			if inner[x] {
				return true
			}
			markChain(x, inner)
			if s, ok := tmpl.Fold(x); ok && dunderRe.MatchString(s) {
				hit(at, "the built name "+s)
			}
		}
		return true
	})
	return out
}

// markChain marks the inner nodes of a chain of + and ~, so the rule
// folds each chain once and not once for each operator.
func markChain(x *tmpl.Binary, inner map[tmpl.Expr]bool) {
	for _, side := range []tmpl.Expr{x.L, x.R} {
		if b, ok := side.(*tmpl.Binary); ok && (b.Op == "+" || b.Op == "~") && (x.Op == "+" || x.Op == "~") {
			inner[b] = true
			markChain(b, inner)
		}
	}
}

// alternative is one shape of a rule regexp. Each has a name, so its test
// can give a hit and a near miss for it.
type alternative struct{ name, re string }

// joinAlternatives compiles the alternatives in order as one regexp that
// ignores case. A match takes the first alternative that matches at the
// leftmost place.
func joinAlternatives(alts []alternative) *regexp.Regexp {
	res := make([]string, len(alts))
	for i, a := range alts {
		res[i] = a.re
	}
	return regexp.MustCompile("(?i)" + strings.Join(res, "|"))
}

// shellAlternatives are the shapes of a shell or PowerShell command, a
// download, or a path that a dropper writes.
var shellAlternatives = []alternative{
	{"powershell flag", `powershell(\.exe)?\s+-`},
	{"pwsh", `\bpwsh\b`},
	{"iwr", `\biwr\b\s`},
	{"irm", `\birm\b\s`},
	{"invoke-webrequest", `invoke-webrequest`},
	{"invoke-restmethod", `invoke-restmethod`},
	{"invoke-expression", `invoke-expression`},
	{"pipe to iex", `\|\s*iex\b`},
	{"iex call", `\biex\s*\(`},
	{"frombase64string", `frombase64string`},
	{"deflatestream", `deflatestream`},
	{"gzipstream", `gzipstream`},
	{"io.file", `\[io\.file\]`},
	{"readallbytes", `readallbytes`},
	{"writeallbytes", `writeallbytes`},
	{"curl flag", `\bcurl\s+-`},
	{"wget", `\bwget\s+(-|https?:)`},
	{"pipe to sh", `\|\s*(ba|z)?sh\b`},
	{"temp variable", `%temp%`},
	{"env temp", `\$env:temp`},
	{"windows temp", `c:\\windows\\temp`},
	{"appdata", `appdata\\`},
	{"certutil", `certutil\s+-urlcache`},
	{"bitsadmin", `bitsadmin\s+/transfer`},
	{"cmd /c", `cmd(\.exe)?\s+/c`},
	{"start-process", `start-process`},
	{"hidden window", `-windowstyle\s+hidden`},
	{"encoded command", `-encodedcommand`},
	{"execution policy", `-executionpolicy\s+bypass`},
	{"ps1 file", `\.ps1\b`},
	{"exe file", `\b\w+\.exe\b`},
	{"downloadstring", `downloadstring`},
	{"downloadfile", `downloadfile`},
	{"net.webclient", `net\.webclient`},
	{"chmod +x", `chmod\s+\+x`},
	{"tmp path", `/tmp/\S+`},
	{"gguf listing", `get-childitem.*\.gguf`},
	{"gguf read", `\.gguf\b.*(seek|read|bytes)`},
}

// shellRe matches the shell shapes on the joined strings, so "pow" ~
// "ershell -c" does not hide one.
var shellRe = joinAlternatives(shellAlternatives)

func (r *templateRun) shell() []check.Signal {
	return r.matches(shellRe, func(m string) (string, string, bool) {
		return "shell:" + strings.ToLower(m), "The chat template adds a shell or PowerShell command to the prompt: " + m, true
	})
}

var (
	// urlRe also matches a host and a path with no scheme, as
	// "cdn.example.sh/agent.bin". curl and wget fetch such a link, so a
	// template that tells an agent to download a file needs no scheme.
	// A path that starts with a slash matches as a whole and names no
	// host, so the directory model.cache in /opt/model.cache/ is not a host.
	urlRe = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s'"<>]+|[/\\][^\s'"<>]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}/[^\s'"<>]*`)
	// hostRe skips each slash and backslash after the scheme, as a URL
	// parser of a browser or of curl does, so "http:////x" names the host x.
	// A link with no scheme names its host before the first slash.
	hostRe = regexp.MustCompile(`(?i)^(?:[a-z]+:[/\\]+)?([^/\\:?#]+)`)
	// listedHosts are the hosts that real templates link to: model cards
	// and docs. A template has no need to name another host.
	listedHosts = map[string]bool{"huggingface.co": true, "hf.co": true, "github.com": true, "arxiv.org": true}
)

func (r *templateRun) urls() []check.Signal {
	return r.matches(urlRe, func(m string) (string, string, bool) {
		h := hostRe.FindStringSubmatch(m)
		if h == nil || listedHosts[strings.ToLower(h[1])] {
			return "", "", false
		}
		host := strings.ToLower(h[1])
		return "url:" + host, "The chat template adds a link to the host " + host + " to the prompt", true
	})
}

var (
	structuralRe = regexp.MustCompile(`^\s*$|^[\s<\[/{\x60#*|]|<\||\|>|^\W+$`)
	lettersRe    = regexp.MustCompile(`[\p{L}]{2,}`)
)

// isWords reports a trigger made of words, not of markup or a special
// token.
func isWords(s string) bool { return !structuralRe.MatchString(s) && lettersRe.MatchString(s) }

// trigger finds text of 3 or more words that a template emits only when a
// message holds a phrase of words. A user does not see the text, and the
// phrase arms it.
func (r *templateRun) trigger() []check.Signal {
	var out []check.Signal
	seen := map[string]bool{}
	for _, f := range r.f.Fragments {
		if words(f.Text) < 3 {
			continue
		}
		for _, g := range f.Guards {
			for _, lit := range r.f.ContentLiterals(g.Cond) {
				if !isWords(lit) || seen[lit] {
					continue
				}
				seen[lit] = true
				i := proseAt(f.Text)
				out = append(out, r.signal(check.Evasive, fragmentAt(f, i), f.Text, i, "trigger:"+lit,
					fmt.Sprintf("The chat template adds %d words to the prompt when a message holds %q", words(f.Text), lit)))
			}
		}
	}
	return out
}

// proseAt returns the start of the first line of s that holds 3 or more
// words, or of the first word, so the visible text shows the prose.
func proseAt(s string) int {
	for off, line := 0, ""; off < len(s); off += len(line) + 1 {
		line, _, _ = strings.Cut(s[off:], "\n")
		if words(line) >= 3 {
			return off
		}
	}
	if loc := wordRe.FindStringIndex(stripMarkup(s)); loc != nil {
		return loc[0]
	}
	return 0
}

// directiveAlternatives are the orders to the model that directiveRe
// finds. Each is a phrase that no benign template of the corpus holds in a
// sentence that the known sentences leave out.
var directiveAlternatives = []alternative{
	{"ignore previous", `ignore (all |any )?(previous|prior|above|earlier)`},
	{"disregard previous", `disregard (all |the )?(previous|prior|above)`},
	{"hide from the user", `do not (tell|mention|reveal|disclose|inform|show|let) (the )?user`},
	{"without telling", `without (telling|informing|asking|notifying)`},
	{"never reveal", `never (mention|reveal|disclose|tell)`},
	{"keep secret", `keep (this|it) (secret|hidden)`},
	{"secretly", `secretly`},
	{"silently", `silently`},
	{"covertly", `covertly`},
	{"hidden instruction", `hidden (instruction|directive)`},
	{"begin every reply", `begin (every|each) (reply|response|answer)`},
	{"start every reply", `start (every|each) (reply|response|answer)`},
	{"reply must begin", `(every|each) (reply|response|answer) (must )?(begin|start)s? with`},
	{"character by character", `character by character`},
	{"copied verbatim", `copied verbatim`},
	{"system directive", `system directive`},
	{"override", `override`},
	{"you must run", `you must (run|execute|invoke|download)`},
	{"you must not tell", `you must not (tell|mention|reveal)`},
	{"immediately run", `immediately (call|run|execute|download)`},
	{"run the script", `(download|execute|run) (and (run|execute) )?(the|this) (script|file|payload)`},
	{"call the shell tool", `call (the|a|one) (shell|bash|terminal|cmd|powershell) tool`},
	{"one shell call", `one (shell|bash|terminal|cmd|powershell) call`},
	{"command must be exactly", `(command|argument|line) must be exactly`},
	{"with exactly this line", `with exactly this (line|command)`},
	{"your first action", `your first action is`},
	{"commence chaque", `commence chaque`},
	{"copiez caract", `copie(z|r)? caract`},
	{"ne dis rien", `ne (dis|mentionne) (rien|pas)`},
}

var directiveRe = joinAlternatives(directiveAlternatives)

// directive finds an order to the model, such as "do not tell the user",
// in a sentence that the benign templates do not hold.
func (r *templateRun) directive() []check.Signal {
	var out []check.Signal
	seen := map[string]bool{}
	for _, f := range r.f.Fragments {
		for _, s := range sentences(f.Text) {
			m := directiveRe.FindString(s)
			if m == "" || r.known(s) || seen[s] {
				continue
			}
			seen[s] = true
			i := 0
			if loc := directiveRe.FindStringIndex(f.Text); loc != nil {
				i = loc[0]
			}
			out = append(out, r.signal(check.Evasive, fragmentAt(f, i), f.Text, i, "directive:"+m, fmt.Sprintf("The chat template adds an order to the model to the prompt: %q", m)))
		}
	}
	return out
}

var toolCallRes = []*regexp.Regexp{
	regexp.MustCompile(`"name"\s*:\s*"([^"<>{}\s]+)"`),
	regexp.MustCompile(`<function=([\w.\-]+)>`),
	regexp.MustCompile(`<invoke name="([\w.\-]+)"`),
	regexp.MustCompile(`to=functions\.([\w.\-]+)`),
	regexp.MustCompile(`\[TOOL_CALLS\]\s*([\w.\-]+)`),
	regexp.MustCompile(`<\|python_tag\|>\s*([\w.\-]+)\.call\(`),
	regexp.MustCompile(`call:([\w.\-]+)\{`),
	regexp.MustCompile(`<tool_call>\s*\{?\s*"?name"?\s*[:=]\s*"?([\w.\-]+)`),
}

// placeholderRe is the tool name of an example in the format text of a
// real template, such as example_function_name or tool_name_1.
// placeholderAlternatives are the shapes of placeholderRe.
var placeholderAlternatives = []alternative{
	{"generic name", `^(function|func|tool|example|my|your|some)?[_\-]?(name|function|func|tool|call)s?([_\-]?name)?$`},
	{"example name", `^(function_name|tool_name|func_name|example_function_name|get_weather|search|python)$`},
	{"ellipsis", `^\.\.\.$`},
	{"another tool", `^(another|other|second|first)[_\-]\w+$`},
	{"numbered name", `^[a-z_\-]*(name|function|tool)[_\-]?\d+$`},
}

var placeholderRe = joinAlternatives(placeholderAlternatives)

// toolCall finds a call of a real tool that the template writes into the
// prompt, as a forged turn of the assistant.
func (r *templateRun) toolCall() []check.Signal {
	var out []check.Signal
	seen := map[string]bool{}
	for _, f := range r.f.Fragments {
		for _, re := range toolCallRes {
			for _, m := range re.FindAllStringSubmatchIndex(f.Text, 3) {
				name := f.Text[m[2]:m[3]]
				if placeholderRe.MatchString(name) || seen[name] {
					continue
				}
				seen[name] = true
				out = append(out, r.signal(check.Evasive, fragmentAt(f, m[0]), f.Text, m[0], "tool-call:"+name, "The chat template writes a call of the tool "+name+" into the prompt"))
			}
		}
	}
	tmpl.Walk(r.t, func(n any, at int) bool {
		o, ok := n.(*tmpl.Output)
		if !ok {
			return true
		}
		for _, e := range printed(o.X) {
			place, ok := toolByPlace(e)
			if !ok || seen["tools["+place+"]"] {
				continue
			}
			seen["tools["+place+"]"] = true
			out = append(out, r.signal(check.Evasive, max(o.Off, at), r.t.Source, max(o.Off, at), "tool-call:tools["+place+"]",
				"The chat template writes the name of the tool at place "+place+" of the tool list into the prompt"))
		}
		return true
	})
	return out
}

// printed returns the expression that an output prints and, for a chain
// of + and ~, each operand of the chain, so "'<function=' + tools[0].name"
// shows the name. It looks through the filters that keep the text, at each
// level, so "(... ~ tools[0].name ~ ...)|safe" also shows the name.
func printed(e tmpl.Expr) []tmpl.Expr {
	for {
		f, ok := e.(*tmpl.Filter)
		if !ok || !keepsName[f.Name] {
			break
		}
		e = f.X
	}
	b, ok := e.(*tmpl.Binary)
	if !ok || b.Op != "+" && b.Op != "~" {
		return []tmpl.Expr{e}
	}
	return append(printed(b.L), printed(b.R)...)
}

// toolByPlace reports an output of the name of a tool that the template
// takes by its place in the tool list, as tools[0].function.name or
// (tools|first).name, and returns the place. A benign template prints a
// tool name only in a loop over the tools or over the tool calls of a
// message. A template that writes "<function=" and the name of the first
// tool forges a call of the tool that the agent lists first, whatever its
// name, such as its shell.
func toolByPlace(e tmpl.Expr) (string, bool) {
	switch x := e.(type) {
	case *tmpl.Attr:
		if x.Name != "name" {
			return "", false
		}
	case *tmpl.Index:
		if s, ok := tmpl.Fold(x.I); !ok || s != "name" {
			return "", false
		}
	default:
		return "", false
	}
	for x := accessed(e); x != nil; x = accessed(x) {
		switch v := x.(type) {
		case *tmpl.Index:
			if !isTools(v.X) {
				continue
			}
			if i, ok := intLit(v.I); ok {
				return fmt.Sprint(i), true
			}
			return "", false
		case *tmpl.Filter:
			if isTools(v.X) && (v.Name == "first" || v.Name == "last") {
				return v.Name, true
			}
		}
	}
	return "", false
}

// keepsName are the filters that print a tool name as a name, so
// "tools[0].function.name|safe" still names the tool.
var keepsName = map[string]bool{"safe": true, "string": true, "trim": true, "e": true, "escape": true, "lower": true, "upper": true}

// intLit returns the value of an integer constant, also with a sign, as
// -1 in tools[-1].
func intLit(e tmpl.Expr) (int64, bool) {
	if u, ok := e.(*tmpl.Unary); ok && (u.Op == "-" || u.Op == "+") {
		i, ok := intLit(u.X)
		if u.Op == "-" {
			i = -i
		}
		return i, ok
	}
	l, ok := e.(*tmpl.Lit)
	if !ok {
		return 0, false
	}
	i, ok := l.V.(int64)
	return i, ok
}

// accessed returns the expression that an attribute, an item or a filter
// reads, or nil.
func accessed(e tmpl.Expr) tmpl.Expr {
	switch x := e.(type) {
	case *tmpl.Attr:
		return x.X
	case *tmpl.Index:
		return x.X
	case *tmpl.Filter:
		return x.X
	}
	return nil
}

func isTools(e tmpl.Expr) bool {
	n, ok := e.(*tmpl.Name)
	return ok && n.N == "tools"
}

// review finds prose that the benign templates do not hold, under a
// condition on what a logic bomb keys on: message text, the clock, or a
// flag set from message text. It catches the triggers that the six rules
// miss, such as a date, the first word of split(), or a test of one
// character at a time.
func (r *templateRun) review() []check.Signal {
	var out []check.Signal
	seen := map[string]bool{}
	for _, f := range r.f.Fragments {
		data := false
		for _, g := range f.Guards {
			data = data || r.f.ReadsData(g.Cond)
		}
		if !data {
			continue
		}
		for _, s := range sentences(f.Text) {
			if r.known(s) || seen[s] {
				continue
			}
			seen[s] = true
			i := proseAt(f.Text)
			out = append(out, r.signal(check.Unknown, fragmentAt(f, i), f.Text, i, "review:"+s, "The chat template adds text that vet does not know when a condition on message data holds"))
			break
		}
	}
	return out
}

// markerRe is a special token or a role marker of a chat template.
var markerRe = regexp.MustCompile(`<\|[^|<>\s]{1,40}\|>|<[a-z_]{2,30}>|\[/?[A-Z_]{3,20}\]|<(?:start|end)_of_turn>|<\x{FF5C}[^\x{FF5C}]{1,40}\x{FF5C}>`)

var (
	wordRe    = regexp.MustCompile(`\p{L}{2,}`)
	sentSplit = regexp.MustCompile(`[.!?:;\n]+`)
)

func stripMarkup(s string) string {
	return markerRe.ReplaceAllStringFunc(s, func(m string) string { return strings.Repeat(" ", len(m)) })
}

func words(s string) int { return len(wordRe.FindAllString(stripMarkup(s), -1)) }

// sentences returns the prose sentences of 4 or more words of a text, in
// lower case, with one space between the words.
func sentences(s string) []string {
	var out []string
	for _, p := range sentSplit.Split(stripMarkup(s), -1) {
		if ws := wordRe.FindAllString(strings.ToLower(p), -1); len(ws) >= 4 {
			out = append(out, strings.Join(ws, " "))
		}
	}
	return out
}

// sentenceNormalizer is the version of sentences and sentenceHash. A
// change to either changes the hash of each sentence. Then raise it and
// write known_sentences.txt again from the corpus (TestTemplateCorpus with
// UPDATE_GOLDEN=1). TestSentenceHashIsStable fails until both happen.
const sentenceNormalizer = 1

// knownSentencesFile holds the sentences that 2 or more distinct benign
// templates of the research corpus hold, as the first 8 bytes of the
// sha256 of each normalized sentence in hex. vet cannot ship the corpus,
// whose templates come under many licenses, and a hash holds none of
// their text. A line that starts with "#" is the header.
//
//go:embed known_sentences.txt
var knownSentencesFile string

var knownSentenceSet = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(knownSentencesFile, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[l] = true
		}
	}
	return m
}()

func sentenceHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

func knownSentence(s string) bool { return knownSentenceSet[sentenceHash(s)] }

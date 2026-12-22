package aitool

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

// builtinSecretWords are the words of a name that mark its value as a
// secret. A name is a flag, a variable, a header or a URL query key. A word
// matches any part of a name, so "key" matches --license-key and api_key.
var builtinSecretWords = []string{
	"token", "key", "secret", "passw", "passphrase", "pwd", "auth", "credential",
	"cookie", "session", "bearer", "jwt", "signature", "dsn",
}

// userinfo is the user and the password of a URL, up to the last "@" before
// the path. brokenUserinfo goes up to the last "@" of the URL, so it also
// takes a password with a "/", a "?" or a "#". vet uses it only for a URL
// that url.Parse refuses, because a valid URL can hold an "@" in its path,
// such as the scope of an npm package.
var (
	userinfo       = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.:-]*://)[^\s/?#]*@`)
	brokenUserinfo = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.:-]*://)\S*@`)
)

const (
	redacted = "<REDACTED>"

	// urlRedacted replaces a secret in a URL, because a URL encodes "<" and ">".
	urlRedacted = "REDACTED"

	// maxDepth limits the pairs and lists in a pair, as in
	// --env=A=1,TOKEN=<token>. Without a limit, an argument such as
	// a=a=a=... takes quadratic time. A deeper part with a secret word goes.
	maxDepth = 4
)

// redactor removes the secret values of an MCP server before the server
// goes into the inventory. The inventory goes into the report and to
// SafeDep Cloud.
type redactor struct {
	words []string
}

// newRedactor returns a redactor with the built-in secret words and the
// words of endpoint.secret_words.
func newRedactor(extra []string) redactor {
	words := slices.Clone(builtinSecretWords)
	for _, w := range extra {
		if w = nameForm(w); w != "" {
			words = append(words, w)
		}
	}
	return redactor{words: words}
}

// nameForm returns a name in lower case with "_" read as "-", so
// --api_key and --api-key are the same flag.
func nameForm(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

func (r redactor) secret(name string) bool {
	name = nameForm(name)
	return slices.ContainsFunc(r.words, func(w string) bool { return strings.Contains(name, w) })
}

// item redacts the command, the arguments and the URL of an MCP server.
func (r redactor) item(it *inventory.Item) {
	if it == nil || it.MCPServer == nil {
		return
	}
	m := it.MCPServer
	m.Command = r.command(m.Command)
	m.Args = r.args(m.Args)
	m.URL = r.url(m.URL)
}

// command redacts a command line word by word. Some agents take a whole
// command line as the command. The script rule of arg would then hide the
// name of the server too. Each word with no secret keeps its text, so a
// command with no secret stays as it is.
//
// vet cannot find the end of each command substitution, as in
// $(case x in x) a;; esac), where the first ")" does not end it. A secret
// in a substitution can then go on past its word. When a ")" comes later in
// the line, vet hides the rest of the line too.
func (r redactor) command(cmd string) string {
	words := shellWords(cmd)
	texts := make([]string, len(words))
	var args []string
	for i, w := range words {
		texts[i] = w.text
		if !w.redirect {
			args = append(args, w.text)
		}
	}
	hidden := r.args(args)
	out := make([]string, len(words))
	for i, w := range words {
		if w.redirect {
			out[i] = r.arg(w.text, 0)
			continue
		}
		out[i], hidden = hidden[0], hidden[1:]
	}
	closing := strings.LastIndexByte(cmd, ')')
	var b strings.Builder
	last := 0
	for i, w := range words {
		b.WriteString(cmd[last:w.start])
		switch {
		case out[i] == texts[i]:
			b.WriteString(cmd[w.start:w.end])
		case out[i] == "" || strings.ContainsFunc(out[i], unicode.IsSpace):
			b.WriteString(`"` + out[i] + `"`)
		default:
			b.WriteString(out[i])
		}
		last = w.end
		if out[i] != texts[i] && opensSubstitution(cmd[w.start:w.end]) && closing >= last {
			return b.String() + " " + redacted
		}
	}
	b.WriteString(cmd[last:])
	return b.String()
}

// args redacts an argument list. A flag that names a secret hides the next
// argument, as in --api-token <token>. A boolean flag that names a secret,
// such as --auth-only, then also hides the next argument. vet accepts this,
// because it cannot know which flags take a value. A header flag that names
// a secret, such as --auth-header, hides all of its header, as it does in
// --auth-header=<header>.
func (r redactor) args(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	hideNext := false
	prev := ""
	for i, arg := range args {
		switch {
		case hideNext:
			out[i], hideNext = redacted, false
		case isHeaderFlag(prev) && isHeaderOperand(arg):
			out[i], hideNext = headerArg(arg)
			if r.takesSecret(prev) {
				out[i] = redacted
			}
		case r.takesSecret(prev):
			out[i] = redacted
		default:
			out[i] = r.arg(arg, 0)
		}
		prev = arg
	}
	return out
}

// takesSecret reports a flag that names a secret and takes its value from
// the next argument.
func (r redactor) takesSecret(flag string) bool {
	if !strings.HasPrefix(flag, "-") || strings.Contains(flag, "=") || isNegated(flag) {
		return false
	}
	return r.secret(flag)
}

// isNegated reports a flag that turns a feature off, such as --no-auth or
// --no-headers. It takes no value.
func isNegated(flag string) bool {
	f := nameForm(flag)
	return slices.ContainsFunc([]string{"--no-", "--disable-", "--skip-"}, func(p string) bool {
		return strings.HasPrefix(f, p)
	})
}

// arg redacts one argument on its own. It removes the value of a pair or a
// header whose name is a secret, all of a script that holds a secret word,
// the secrets of a URL, and the secrets of each part of a connection string.
func (r redactor) arg(arg string, depth int) string {
	if depth > maxDepth {
		if r.secret(arg) {
			return redacted
		}
		return r.url(arg)
	}
	if line, ok := strings.CutPrefix(arg, "-H"); ok && strings.Contains(line, ":") {
		return "-H" + headerLine(line)
	}
	if name, value, ok := cutPair(arg); ok {
		switch {
		// cutPair hides a subscript that is not a name, as in OPTS[api key],
		// so vet reads the secret words in the name as it was.
		case r.secret(strings.TrimSuffix(arg, "="+value)):
			return name + "=" + redacted
		case isHeaderFlag(name):
			return name + "=" + headerLine(value)
		}
		return name + "=" + r.arg(value, depth+1)
	}
	if name, ok := headerName(arg); ok && r.secret(name) {
		return headerLine(arg)
	}
	// vet cannot split a shell script or a JSON text into names and
	// values, so it hides all of a script that holds a secret word.
	if isScript(arg) && r.secret(arg) {
		return redacted
	}
	s := r.credentials(arg)
	if isList(s) {
		// A URL with a "," or a ";" in its path also reads as a list. Its
		// query keys then lose their context in the parts, so the query
		// rule runs over the whole string too.
		return r.query(r.list(s, depth))
	}
	return r.query(s)
}

// isList reports a connection string or a list of pairs. Its first ";", "&"
// or "," comes before any "?" or "#". A "?" in a password, as in
// Server=h;Pwd=a?b, then does not make the string a URL.
func isList(s string) bool {
	i := strings.IndexAny(s, ";&,")
	if i < 0 {
		return false
	}
	j := strings.IndexAny(s, "?#")
	return j < 0 || i < j
}

// list redacts each part of a connection string, such as
// Server=h;Pwd=<password>, or of a list of pairs, such as
// A=1,API_TOKEN=<token>. It splits s only at its strongest separator, in
// the order ";", "&", ",". A password in Host=h;Pwd=a&b=c then keeps its
// "&", and a part that is itself a list goes through arg again. A part with
// no name after a part that hides a secret can be a part of that secret, as
// in Pwd=a;b, so it goes too.
func (r redactor) list(s string, depth int) string {
	sep := ","
	switch {
	case strings.Contains(s, ";"):
		sep = ";"
	case strings.Contains(s, "&"):
		sep = "&"
	}
	hiding := false
	return mapParts(s, sep, func(part string) string {
		if _, _, ok := cutPair(part); !ok && hiding {
			return redacted
		}
		out := r.arg(part, depth+1)
		// Each rule of arg writes a marker where it hides a secret, and both
		// markers hold urlRedacted. The marker can also be the secret
		// itself, as in Pwd=<REDACTED>, so a part that keeps its text can
		// still hide a secret.
		hiding = strings.Contains(out, urlRedacted)
		return out
	})
}

// url removes the user and the password of each URL in s, and the values of
// the query and fragment keys that name a secret.
func (r redactor) url(s string) string { return r.query(r.credentials(s)) }

// credentials removes the user and the password of each URL in s, also when
// url.Parse refuses s.
func (r redactor) credentials(s string) string {
	if _, err := url.Parse(s); err != nil && !strings.ContainsFunc(s, unicode.IsSpace) {
		s = brokenUserinfo.ReplaceAllString(s, "${1}"+urlRedacted+"@")
	}
	return userinfo.ReplaceAllString(s, "${1}"+urlRedacted+"@")
}

// query removes the values of the query and fragment keys of s that name a
// secret. It reads a query in any string, such as
// localhost:3000/sse?token=<token>. A "?" in a value is a part of the value.
// A part with no name after a secret pair is a part of its value too, as in
// ?password=a#b. Some servers split a query at ";", and some only at "&",
// such as Python's parse_qs. vet finds a secret key at either, but hides
// all that follows it up to the next "&", as in ?token=a;b=c.
func (r redactor) query(s string) string {
	i := strings.IndexAny(s, "?#")
	if i < 0 {
		return s
	}
	hiding := false
	return s[:i+1] + mapParts(s[i+1:], "&", func(field string) string {
		secret := false
		return mapParts(field, ";#", func(pair string) string {
			key, _, ok := strings.Cut(pair, "=")
			if secret || !ok && hiding {
				return urlRedacted
			}
			if !ok {
				return pair
			}
			name, err := url.QueryUnescape(key)
			if err != nil {
				name = key
			}
			if hiding = r.secret(name); hiding {
				secret = true
				return key + "=" + urlRedacted
			}
			return pair
		})
	})
}

// isScript reports a text that vet cannot split into names and values. It is
// a JSON text, a text that starts with "(", such as the value of the compound
// assignment ARGS=(--token=<token>), or a shell script with white space and a
// "=", a "$", a shell operator or a flag. A path with a space, such as
// "Application Support/Claude/ext/index.js", is not a script.
func isScript(s string) bool {
	if strings.ContainsAny(s, "\"'{}`") || strings.HasPrefix(s, "(") {
		return true
	}
	if !strings.ContainsFunc(s, unicode.IsSpace) {
		return false
	}
	return strings.ContainsAny(s, "=$|;&") || strings.Contains(s, " -") || strings.Contains(s, "\t-") || strings.Contains(s, "\n-")
}

// word is a word of a command line and its place in the line. The target
// of a redirection, such as /dev/null in 2>/dev/null, is not an argument of
// the command.
type word struct {
	text       string
	start, end int
	redirect   bool
}

// expansion is a command substitution, a process substitution, a subshell, a
// parameter expansion or an array subscript that is open in a command line,
// with the quote that was open around it and the byte that ends it.
type expansion struct {
	quote, end byte
}

var closer = map[byte]byte{'(': ')', '{': '}', '[': ']'}

// shellWords splits a command line into words at white space and at the
// shell operators "|", "&", ";", "(", ")", "<" and ">", as a shell does, so
// true|API_TOKEN=<token> server has the word API_TOKEN=<token>. The value of
// a compound assignment, as in API_TOKEN=(<token>), is a part of its word.
// After that value, a "(" opens another value only after a "]=", as in
// API_TOKEN[x]=()API_TOKEN[x]=(<token>). bash refuses such a word, and vet
// hides it whole.
// The word after a "<" or a ">" is the target of a redirection, and the
// number of a file descriptor, as in 2>/dev/null, is not a word. The name
// that bash gives a new file descriptor, as in {fd}>/dev/null, is also not a
// word. A part in
// quotes keeps its white space and its operators and loses its quotes. A
// backslash keeps the next character, so abc\ def is one word. In double
// quotes, a backslash keeps only a quote, a backslash, a "$" or a "`". In
// $'...', vet decodes each escape as bash does, so $'--tok\x65n' is --token
// and $'a\' b' is one word. A NUL ends the text of its $'...', as in bash,
// so $'--to\0x'ken is --token. bash reads $"..." as "..." when it has no
// translation, so $"--api-key" is --api-key. A backslash and a newline out
// of single quotes join two lines, so they are not a part of a word. They
// also join a "$", a "<" or a ">" to the next character, as in
// $\<newline>(printf abc). A command substitution, $(...) or `...`, is a
// part of its word with its white space, as in
// --token $(printf abc). Quotes start again in $(...), as in a shell. A ")"
// in quotes there, or the ")" of a subshell, as in $( (a); b), does not end
// it. The quotes around "$(...)" go on after it. A process substitution,
// <(...) or >(...), is a part of its word in the same way, and it is not a
// redirection. A backslash and a newline in the number of a file descriptor,
// as in 2\<newline>>x, do not change the number. A parameter expansion,
// ${...}, is also a part of its word, as in API_TOKEN=${VALUE:-a <token>}.
// The first "}" out of quotes ends it, as in bash. An arithmetic expansion,
// $[...], is a part of its word in the same way, as in
// API_TOKEN=$[1 + 2]<token>. A "$" after a backslash is text, so \$[x]
// starts no expansion. The subscript after a
// name, as in API_TOKEN[1 + 1]=<token>, is a part of its word up to its
// "]", with the brackets in it, as in API_TOKEN[INDEX[1 + 1]]=<token>. bash splits such a word when it is not an assignment, so vet keeps
// more in one word than bash does, and it never keeps less.
func shellWords(s string) []word {
	var words []word
	var b strings.Builder
	start := -1
	var quote byte
	var outer []expansion
	tick, nul, redirect := false, false, false
	var name namePrefix
	var assign assignment
	opener := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != '\'' && quote != '$' && c == '\\' && i+1 < len(s) && s[i+1] == '\n' {
			i++
			continue
		}
		next := i + 1
		if c == '$' || c == '<' || c == '>' {
			next = afterJoins(s, next)
		}
		top := quote == 0 && len(outer) == 0 && !tick
		compound := top && c == '(' && assign.opens(b.String())
		process := quote == 0 && (c == '<' || c == '>') && next < len(s) && s[next] == '('
		if top && !compound && !process && strings.IndexByte(" \t\r\n\v\f|&;()<>", c) >= 0 {
			isRedirect := c == '<' || c == '>'
			descriptor := start >= 0 && isRedirect && isDescriptor(strings.ReplaceAll(s[start:i], "\\\n", ""))
			if start >= 0 && !descriptor {
				words = append(words, word{text: b.String(), start: start, end: i, redirect: redirect})
				redirect = false
			}
			b.Reset()
			name = namePrefix{}
			assign = assignment{}
			start = -1
			redirect = redirect || isRedirect
			continue
		}
		if quote != '\'' && quote != '$' {
			switch {
			case process || c == '$' && next < len(s) && strings.IndexByte("({[", s[next]) >= 0:
				outer = append(outer, expansion{quote: quote, end: closer[s[next]]})
				quote = 0
				opener = next
			case compound || c == '(' && len(outer) > 0 && outer[len(outer)-1].end == ')' && quote == 0 && i != opener:
				outer = append(outer, expansion{end: ')'})
			case c == '[' && quote == 0 && (top && name.of(b.String()) || len(outer) > 0 && outer[len(outer)-1].end == ']' && i != opener):
				outer = append(outer, expansion{end: ']'})
			case strings.IndexByte(")}]", c) >= 0 && len(outer) > 0 && outer[len(outer)-1].end == c && quote == 0:
				quote = outer[len(outer)-1].quote
				outer = outer[:len(outer)-1]
			case c == '`':
				tick = !tick
			}
		}
		if start < 0 {
			start = i
		}
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case quote == '$':
			switch {
			case c == '\'':
				quote, nul = 0, false
			case c == '\\' && i+1 < len(s):
				text, n := ansiEscape(s[i+1:])
				i += n
				nul = nul || text == "\x00"
				if !nul {
					b.WriteString(text)
				}
			case !nul:
				b.WriteByte(c)
			}
		case quote == 0 && c == '$' && next < len(s) && s[next] == '\'':
			quote = '$'
			i = next
		case quote == 0 && c == '$' && next < len(s) && s[next] == '"':
			quote = '"'
			i = next
		case c == '\\' && i+1 < len(s) && (quote == 0 || strings.IndexByte("\"\\$`", s[i+1]) >= 0):
			i++
			b.WriteByte(s[i])
		case quote == '"' && c == '"':
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		default:
			b.WriteByte(c)
		}
	}
	if start >= 0 {
		words = append(words, word{text: b.String(), start: start, end: len(s), redirect: redirect})
	}
	return words
}

// afterJoins returns the index of the first byte from i on that is not in a
// backslash and a newline. bash removes each such pair before it reads the
// line.
func afterJoins(s string, i int) int {
	for i+1 < len(s) && s[i] == '\\' && s[i+1] == '\n' {
		i += 2
	}
	return i
}

// assignment tracks a word that is a shell assignment with a compound
// value, as in API_TOKEN=(<token>) or KEYS+=(<key>).
type assignment struct {
	opened, element bool
}

// opens reports if a "(" after word opens a compound value. The word is an
// assignment with no value yet, such as API_TOKEN= or KEYS+=. After the first
// value, the word is the same assignment as long as it is one word. cutPair
// then reads a later "]=" as a second end of the subscript, and it hides the
// subscript and the value. So a "(" after such a "]=" opens a value too.
// opens reads the whole word only at its first "(", so a word of many values
// takes linear time.
func (a *assignment) opens(word string) bool {
	if a.opened {
		return a.element && (strings.HasSuffix(word, "]=") || strings.HasSuffix(word, "]+="))
	}
	name, value, ok := cutPair(word)
	a.opened = ok && value == ""
	a.element = strings.Contains(name, "[")
	return a.opened
}

// isNumber reports a number of a file descriptor, such as the 2 in
// 2>/dev/null. A quoted "2" is an argument.
func isNumber(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// isDescriptor reports if the text right before a "<" or a ">" names a file
// descriptor, as 2 in 2>/dev/null or {fd} in {fd}>/dev/null do.
func isDescriptor(s string) bool {
	if name, ok := strings.CutPrefix(s, "{"); ok {
		name, ok = strings.CutSuffix(name, "}")
		return ok && isVariable(name)
	}
	return isNumber(s)
}

// isVariable reports a name that bash takes for a variable, such as fd. A
// flag name, such as api-key, is not one.
func isVariable(s string) bool {
	return s != "" && (s[0] < '0' || s[0] > '9') && !strings.ContainsFunc(s, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_'
	})
}

// ansiEscape decodes the escape after a backslash in $'...', as bash does.
// It returns the text of the escape and the number of bytes it takes after
// the backslash. bash keeps the backslash of an escape that it does not know.
func ansiEscape(s string) (string, int) {
	if i := strings.IndexByte("abeEfnrtv", s[0]); i >= 0 {
		return "\a\b\x1b\x1b\f\n\r\t\v"[i : i+1], 1
	}
	switch s[0] {
	case '\\', '\'', '"', '?':
		return s[:1], 1
	case 'c':
		if len(s) > 1 && s[1] != '\'' {
			return string([]byte{s[1] & 0x1f}), 2
		}
	case 'x':
		if v, n := number(s[1:], 2, 16); n > 0 {
			return string([]byte{byte(v)}), n + 1
		}
	case 'u', 'U':
		size := 4
		if s[0] == 'U' {
			size = 8
		}
		if v, n := number(s[1:], size, 16); n > 0 {
			return string(rune(v)), n + 1
		}
	}
	if v, n := number(s, 3, 8); n > 0 {
		return string([]byte{byte(v)}), n
	}
	return `\` + s[:1], 1
}

// number reads a number of at most size digits in base from the start of s.
func number(s string, size, base int) (v, n int) {
	for ; n < size && n < len(s); n++ {
		c := s[n]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		d := strings.IndexByte("0123456789abcdef"[:base], c)
		if d < 0 {
			break
		}
		v = v*base + d
	}
	return v, n
}

// mapParts applies f to each part of s between the bytes of seps, and keeps
// the separators.
func mapParts(s, seps string, f func(string) string) string {
	var b strings.Builder
	start := 0
	for i := range len(s) {
		if strings.IndexByte(seps, s[i]) >= 0 {
			b.WriteString(f(s[start:i]))
			b.WriteByte(s[i])
			start = i + 1
		}
	}
	b.WriteString(f(s[start:]))
	return b.String()
}

// cutPair splits a name=value argument, such as --api-key=<key> or
// GITHUB_TOKEN=<token>. A URL with a query is not a pair. bash also takes
// API_TOKEN+=<token>, which appends to a variable, and KEYS[$i]=<key>, which
// sets an element of an array. The subscript of an element ends at a "]"
// before a "=" or a "+=". A subscript can hold such a "]", as in
// OPTS[INDEX[0]=1]=<value>, and so can a value, as in OPTS[0]=a]=b. A word
// from a command line has also lost its quotes. So when a word holds more
// than one such "]", vet cannot tell where the value starts, and it hides
// the subscript and the value. vet keeps the name of a pair, so it hides a
// subscript that is not a name, such as $i or the URL in
// OPTS[https://user:***@db].
func cutPair(arg string) (name, value string, ok bool) {
	variable, rest, element := strings.Cut(arg, "[")
	if !element || strings.Contains(variable, "=") {
		name, value, ok = strings.Cut(arg, "=")
		if !ok || !isName(strings.TrimSuffix(name, "+")) {
			return "", "", false
		}
		return name, value, true
	}
	if !isName(variable) {
		return "", "", false
	}
	switch strings.Count(rest, "]=") + strings.Count(rest, "]+=") {
	case 0:
		return "", "", false
	case 1:
		end := max(strings.Index(rest, "]="), strings.Index(rest, "]+="))
		subscript, rest := rest[:end], rest[end+1:]
		op, value, _ := strings.Cut(rest, "=")
		if !isName(subscript) {
			subscript = redacted
		}
		return variable + "[" + subscript + "]" + op, value, true
	}
	if strings.HasSuffix(rest, "]=") || strings.HasSuffix(rest, "]+=") {
		return variable + "[" + redacted + "]", "", true
	}
	return variable + "[" + redacted + "]", redacted, true
}

// headerName returns the name of a header line, such as
// "Authorization: Bearer <token>". The name can be any HTTP field name, such
// as X+Api+Key. vet also takes white space around the name, as in
// "X-API-Key : <key>", because curl sends such a line as it is.
func headerName(arg string) (string, bool) {
	name, _, ok := strings.Cut(arg, ":")
	name = strings.TrimSpace(name)
	if !ok || !isFieldName(name) {
		return "", false
	}
	return name, true
}

// opensSubstitution reports a word that holds the start of a command or a
// process substitution, whose end vet cannot always find. bash joins the
// lines first, as in $\<newline>(printf abc).
func opensSubstitution(word string) bool {
	word = strings.ReplaceAll(word, "\\\n", "")
	return slices.ContainsFunc([]string{"$(", "<(", ">("}, func(open string) bool {
		return strings.Contains(word, open)
	})
}

// isName reports a name of letters, digits, "-", "_" and ".".
func isName(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.'
	})
}

// namePrefix reports if a word that grows is still a name. A word that is
// not a name never becomes one, so namePrefix keeps that result and does not
// read the word again. A word with many "[", as in a[x][x]..., then takes
// linear time, and a long command line cannot stall the audit.
type namePrefix struct {
	broken bool
}

func (p *namePrefix) of(word string) bool {
	p.broken = p.broken || !isName(word)
	return !p.broken
}

// isHeaderFlag reports a flag that takes an HTTP header, such as --header
// of mcp-remote, --headers of mcp-proxy or -H of curl.
func isHeaderFlag(arg string) bool {
	if arg == "-H" {
		return true
	}
	name, ok := strings.CutPrefix(nameForm(arg), "--")
	return ok && !isNegated(arg) && (strings.HasSuffix(name, "header") || strings.HasSuffix(name, "headers"))
}

// isHeaderOperand reports an argument that a header flag takes. curl sends
// a header line that starts with "-", such as -X-Tenant:<tenant>, as it is,
// also with white space in its name. An argument that starts with "-" and
// has no ":", such as --verbose, or a "=" before its ":", such as
// --listen=h:8080, is the next flag.
func isHeaderOperand(arg string) bool {
	name, _, ok := strings.Cut(arg, ":")
	return !strings.HasPrefix(arg, "-") || ok && !strings.Contains(name, "=")
}

// isFieldName reports an HTTP field name, as RFC 9110 gives it. It can hold
// a "+" or a "!", which isName does not accept.
func isFieldName(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !isName(string(c)) && !strings.ContainsRune("!#$%&'*+^`|~", c)
	})
}

// headerArg redacts the argument after a header flag. A header line goes
// through headerLine. A bare header name, as in mcp-proxy --headers NAME
// VALUE, or a name with an empty value, as in --header "X-API-Key:" VALUE,
// stays, and the value in the next argument goes. Any other argument goes,
// and so does the next one.
func headerArg(arg string) (string, bool) {
	if _, value, ok := strings.Cut(arg, ":"); ok {
		return headerLine(arg), strings.TrimSpace(value) == ""
	}
	if isHeaderName(arg) {
		return arg, true
	}
	return redacted, true
}

// isHeaderName reports a plain header name, such as X-API-Key. A name with
// a ".", a "+" or white space can also be a token, such as a JWT or
// "Bearer abc" in "Bearer abc:def", so vet does not keep it.
func isHeaderName(s string) bool { return isName(s) && !strings.Contains(s, ".") }

// headerLine keeps the name of a header line and hides its value. A line
// whose name is not a header name goes whole.
func headerLine(line string) string {
	name, _, ok := strings.Cut(line, ":")
	if !ok || !isHeaderName(name) {
		return redacted
	}
	return headerValue(line)
}

// headerValue keeps the name of a header line and hides its value. A record
// holds the names of the headers of an MCP server, never their values.
func headerValue(header string) string {
	i := strings.IndexByte(header, ':')
	j := i + 1
	for j < len(header) && (header[j] == ' ' || header[j] == '\t') {
		j++
	}
	return header[:j] + redacted
}

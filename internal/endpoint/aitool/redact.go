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

	// nameEnds holds the bytes that start a name. A secret word in the host
	// or the path of a URL, or in the value of a pair in a list, is then not
	// a part of the name after it, as in https://auth.example.com:8443/sse or
	// HOST=keyserver,DEBUG=1.
	nameEnds = "/.,;&?"
)

// headerFlags take a header name and its value apart, as mcp-proxy does in
// --headers Authorization <token>.
var headerFlags = []string{"-H", "--headers"}

// redactor removes the secret values of an MCP server before the server
// goes into the inventory. The inventory goes into the report and to
// SafeDep Cloud. It finds a secret by its name only, and it does not read a
// command line as a shell does. This is best effort: a secret with no name,
// or with a name that vet does not see, stays.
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

// command redacts a command line. It splits the line at white space and
// keeps the words before the first word with a secret. It hides the rest
// of the line, because a quote, an escape or a substitution can carry a
// secret past the end of its word.
func (r redactor) command(cmd string) string {
	words := strings.Fields(cmd)
	out := r.args(words)
	for i, w := range words {
		if out[i] == w {
			continue
		}
		if i+1 < len(words) && !strings.HasSuffix(out[i], redacted) {
			out[i] += " " + redacted
		}
		return strings.Join(out[:i+1], " ")
	}
	return cmd
}

// args redacts an argument list. A flag that names a secret hides the next
// argument, as in --api-token <token>. vet cannot know which flags take a
// value, so a boolean flag that names a secret, such as --auth-only, also
// hides the next argument. After a header flag, a header name that names a
// secret hides the next argument too.
func (r redactor) args(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	hideNext := false
	prev := ""
	for i, arg := range args {
		o, next := r.arg(arg)
		if hideNext {
			o = redacted
		}
		if o == arg && slices.Contains(headerFlags, prev) && r.secret(arg) {
			next = true
		}
		out[i], hideNext, prev = o, next, arg
	}
	return out
}

// arg redacts one argument, and it reports if the next argument is the
// value of this one. An argument with white space, such as the script of
// sh -c, is a command line.
func (r redactor) arg(arg string) (string, bool) {
	if strings.ContainsFunc(arg, unicode.IsSpace) {
		return r.command(arg), false
	}
	arg = credentials(arg)
	if i := r.valueAt(arg); i >= 0 {
		if i == len(arg) {
			return arg, true
		}
		return arg[:i] + redacted, false
	}
	flag := strings.Trim(arg, `"'`)
	return arg, strings.HasPrefix(flag, "-") && r.secret(flag)
}

// url removes the user and the password of a URL, and all that follows the
// first query or fragment key that names a secret.
func (r redactor) url(s string) string {
	s = credentials(s)
	if i := r.valueAt(s); i >= 0 {
		return s[:i] + urlRedacted
	}
	return s
}

// valueAt returns the index where the value of the first secret name in s
// starts. A name ends at a "=" or a ":", as in --api-key=<key>,
// Authorization:<token>, ?token=<token>, REGION=eu,API_TOKEN=<token> or
// Server=db;Pwd=<password>. The value goes to the end of s, because vet
// cannot know where a secret ends. It returns -1 when s holds no secret
// name.
func (r redactor) valueAt(s string) int {
	start := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '=' || s[i] == ':':
			if r.secret(s[start:i]) {
				return i + 1
			}
			start = i + 1
		case strings.IndexByte(nameEnds, s[i]) >= 0:
			start = i + 1
		}
	}
	return -1
}

// credentials removes the user and the password of each URL in s, also when
// url.Parse refuses s.
func credentials(s string) string {
	if _, err := url.Parse(s); err != nil && !strings.ContainsFunc(s, unicode.IsSpace) {
		s = brokenUserinfo.ReplaceAllString(s, "${1}"+urlRedacted+"@")
	}
	return userinfo.ReplaceAllString(s, "${1}"+urlRedacted+"@")
}

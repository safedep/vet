package aitool

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// The inventory goes to SafeDep Cloud after vet auth login. A named secret in
// the arguments of an MCP server must not go with it.
func TestRedactorArgsHidesSecretValues(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"token pair", []string{"--token=sk-ant-12345"}, []string{"--token=<REDACTED>"}},
		{"github token pair", []string{"--github-token=ghp-abc"}, []string{"--github-token=<REDACTED>"}},
		{"upper case and underscore", []string{"--API_KEY=abc"}, []string{"--API_KEY=<REDACTED>"}},
		{"split values", []string{"--api-token", "abc", "--port", "8080"}, []string{"--api-token", "<REDACTED>", "--port", "8080"}},
		{"boolean flag before a secret flag", []string{"--auth", "--api-key", "abc"}, []string{"--auth", "<REDACTED>", "<REDACTED>"}},
		{"a flag that holds a secret word hides its value", []string{"--max-tokens", "4096"}, []string{"--max-tokens", "<REDACTED>"}},
		{"header with no space", []string{"--header", "Authorization:Bearer abc"}, []string{"--header", "Authorization:<REDACTED>"}},
		{"header with a space", []string{"--header", "Authorization: Bearer abc"}, []string{"--header", "Authorization: <REDACTED>"}},
		{"curl header", []string{"-H", "X-API-Key: abc"}, []string{"-H", "X-API-Key: <REDACTED>"}},
		{"header with its value apart", []string{"--header", "X-API-Key:", "abc", "--port", "1"}, []string{"--header", "X-API-Key:", "<REDACTED>", "--port", "1"}},
		{"header name and value apart", []string{"--headers", "Authorization", "Bearer abc", "-H", "X-API-Key", "abc", "https://h/sse"}, []string{"--headers", "Authorization", "<REDACTED>", "-H", "X-API-Key", "<REDACTED>", "https://h/sse"}},
		{"header of a name with no secret word", []string{"--header", "X-Tenant: acme", "--port", "1"}, []string{"--header", "X-Tenant: acme", "--port", "1"}},
		{"argument after a header line with a secret", []string{"--header", "Authorization: Bearer abc", "--port", "1"}, []string{"--header", "Authorization: <REDACTED>", "--port", "1"}},
		{"docker env", []string{"run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=abc", "-e", "GITHUB_HOST"}, []string{"run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=<REDACTED>", "-e", "GITHUB_HOST"}},
		{"env name only", []string{"-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"}, []string{"-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"}},
		{"env list", []string{"--env=REGION=eu,API_TOKEN=abc"}, []string{"--env=REGION=eu,API_TOKEN=<REDACTED>"}},
		{"connection string", []string{"Pwd=abc;Encrypt=true"}, []string{"Pwd=<REDACTED>"}},
		{"secret word in the value before a semicolon", []string{"Server=keyserver;Database=app"}, []string{"Server=keyserver;Database=app"}},
		{"secret word in the value before a comma", []string{"--env=HOST=keyserver,DEBUG=1"}, []string{"--env=HOST=keyserver,DEBUG=1"}},
		{"secret word in a path", []string{"/run/secrets/app:/app"}, []string{"/run/secrets/app:/app"}},
		{"json text", []string{`{"region":"eu","apiKey":"abc"}`}, []string{`{"region":"eu","apiKey":<REDACTED>`}},
		{"url credentials", []string{"https://user:pw@mcp.example.com/sse"}, []string{"https://REDACTED@mcp.example.com/sse"}},
		{"url credentials in a pair", []string{"--db-url=postgres://user:***@db/app"}, []string{"--db-url=postgres://REDACTED@db/app"}}, // trufflehog:ignore
		{"url query", []string{"https://h/sse?region=eu&api_key=abc"}, []string{"https://h/sse?region=eu&api_key=<REDACTED>"}},
		{"secret pair after a comma in a url query", []string{"--env=BASE_URL=https://h/?region=eu,API_TOKEN=abc"}, []string{"--env=BASE_URL=https://h/?region=eu,API_TOKEN=<REDACTED>"}},
		{"shell script", []string{"-c", "npx server --token abc --port 1"}, []string{"-c", "npx server --token <REDACTED>"}},
		{"plain args", []string{"-y", "@safedep/mcp", "--port=8080", "server.js"}, []string{"-y", "@safedep/mcp", "--port=8080", "server.js"}},
		{"plain url", []string{"https://mcp.example.com:8443/sse?region=eu"}, []string{"https://mcp.example.com:8443/sse?region=eu"}},
		{"secret word in a url host", []string{"https://auth.example.com:8443/sse"}, []string{"https://auth.example.com:8443/sse"}},
		{"secret word in a url path", []string{"https://h/keys?region=eu"}, []string{"https://h/keys?region=eu"}},
		{"secret word in a url query value", []string{"https://h/sse?mode=keys&region=eu"}, []string{"https://h/sse?mode=keys&region=eu"}},
		{"npm scope in a url path", []string{"https://unpkg.com/@scope/pkg@1.0.0"}, []string{"https://unpkg.com/@scope/pkg@1.0.0"}},
		{"path with a space", []string{"/Users/me/Library/Application Support/Claude/ext/keychain/index.js"}, []string{"/Users/me/Library/Application Support/Claude/ext/keychain/index.js"}},
		{"empty", []string{}, []string{}},
		{"nil", nil, nil},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.args(tc.in))
		})
	}
}

// Some agents take a whole command line as the command. vet does not read it
// as a shell does. It keeps the words before the first secret, so the name
// of the server stays, and it hides the rest of the line, so no part of a
// quoted or escaped secret stays.
func TestRedactorCommandHidesTheLineFromTheFirstSecret(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"no secret", "npx  -y @scope/server --port 8080", "npx  -y @scope/server --port 8080"},
		{"split value", "npx -y server --api-key abc --port 1", "npx -y server --api-key <REDACTED>"},
		{"pair", "npx -y server --github-token=abc --port 1", "npx -y server --github-token=<REDACTED>"},
		{"quoted header", `mcp-remote https://h/sse --header "Authorization: Bearer abc" --debug`, `mcp-remote https://h/sse --header "Authorization: <REDACTED>`},
		{"variable before the command", "GITHUB_TOKEN=abc npx server", "GITHUB_TOKEN=<REDACTED>"},
		{"quoted value with white space", "server --token 'abc def' --port 1", "server --token <REDACTED>"},
		{"quoted flag", `server "--api-key" abc`, `server "--api-key" <REDACTED>`},
		{"carriage return in a value", "server --token abc\rdef --port 1", "server --token <REDACTED>"},
		{"secret element after a compound value", "ARGS=(x)API_TOKEN[0]=(abc) server", "ARGS=(x)API_TOKEN[0]=<REDACTED>"},
		{"url credentials", "mcp-remote https://user:pw@h/sse --port 1", "mcp-remote https://REDACTED@h/sse <REDACTED>"},
		{"url credentials at the end", "mcp-remote https://user:pw@h/sse", "mcp-remote https://REDACTED@h/sse"},
		{"secret flag at the end", "server --token", "server --token"},
		{"empty", "", ""},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.command(tc.in))
		})
	}
}

// One user can write an MCP config that root reads with --all-users. A long
// argument or command line must not stall the audit.
func TestRedactorTakesLinearTime(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"argument of many pairs", strings.Repeat("a=", 400_000), strings.Repeat("a=", 400_000)},
		{"command line of many words", strings.Repeat("a=b ", 200_000) + "--token abc", strings.Repeat("a=b ", 200_000) + "--token <REDACTED>"},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			assert.Equal(t, []string{tc.want}, r.args([]string{tc.in}))
			assert.Less(t, time.Since(start), 2*time.Second)
		})
	}
}

// A user can name the secrets of an MCP server that the built-in words miss.
func TestRedactorArgsHidesTheSecretWordsOfTheConfig(t *testing.T) {
	cases := []struct {
		name    string
		in      []string
		want    []string
		builtin []string
	}{
		{"split flag", []string{"--license", "L1"}, []string{"--license", "<REDACTED>"}, []string{"--license", "L1"}},
		{"flag pair", []string{"--license-file=L1"}, []string{"--license-file=<REDACTED>"}, []string{"--license-file=L1"}},
		{"variable", []string{"ACME_LICENSE=L1"}, []string{"ACME_LICENSE=<REDACTED>"}, []string{"ACME_LICENSE=L1"}},
		{"header line", []string{"X-License: L1"}, []string{"X-License: <REDACTED>"}, []string{"X-License: L1"}},
		{"url query key", []string{"https://h/sse?license=L1"}, []string{"https://h/sse?license=<REDACTED>"}, []string{"https://h/sse?license=L1"}},
		{"word with an underscore", []string{"--tenant-id", "T1"}, []string{"--tenant-id", "<REDACTED>"}, []string{"--tenant-id", "T1"}},
		{"other flag", []string{"--region", "eu"}, []string{"--region", "eu"}, []string{"--region", "eu"}},
	}
	withWords := newRedactor([]string{"license", "TENANT_ID"})
	builtin := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, withWords.args(tc.in))
			assert.Equal(t, tc.builtin, builtin.args(tc.in))
		})
	}
}

func TestRedactorURL(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"credentials", "https://user:pw@mcp.example.com/sse", "https://REDACTED@mcp.example.com/sse"},
		{"token as user", "https://abc@mcp.example.com/sse", "https://REDACTED@mcp.example.com/sse"},
		{"password with a slash", "postgres://user:pa/ss@db/app", "postgres://REDACTED@db/app"}, // trufflehog:ignore
		{"secret query", "https://mcp.example.com/sse?region=eu&api_key=abc&x=1", "https://mcp.example.com/sse?region=eu&api_key=REDACTED"},
		{"secret fragment", "https://h/cb#access_token=abc&state=s", "https://h/cb#access_token=REDACTED"},
		{"no secret", "https://mcp.example.com/sse?region=eu", "https://mcp.example.com/sse?region=eu"},
		{"empty", "", ""},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.url(tc.in))
		})
	}
}

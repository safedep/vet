package aitool

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The inventory goes to SafeDep Cloud after vet auth login. A secret in the
// arguments of an MCP server must not go with it.
func TestRedactorArgsHidesSecretValues(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"token pair", []string{"--token=sk-ant-12345"}, []string{"--token=<REDACTED>"}},
		{"api key pair", []string{"--api-key=my-secret-key"}, []string{"--api-key=<REDACTED>"}},
		{"password pair", []string{"--password=hunter2"}, []string{"--password=<REDACTED>"}},
		{"secret pair", []string{"--secret=top-secret"}, []string{"--secret=<REDACTED>"}},
		{"credentials pair", []string{"--credentials=cred-value"}, []string{"--credentials=<REDACTED>"}},
		{"passphrase pair", []string{"--passphrase=s3cr3t"}, []string{"--passphrase=<REDACTED>"}},
		{"upper case", []string{"--TOKEN=secret", "--Api-Key=key123"}, []string{"--TOKEN=<REDACTED>", "--Api-Key=<REDACTED>"}},
		{"underscore pair", []string{"--api_key=s3cr3t"}, []string{"--api_key=<REDACTED>"}},
		{"secret word in an array subscript", []string{"OPTS[api_key]=abc"}, []string{"OPTS[api_key]=<REDACTED>"}},
		{"URL credentials in an array subscript", []string{"OPTIONS[https://user:pw@db]=x"}, []string{"OPTIONS[<REDACTED>]=x"}},
		{"arithmetic subscript of a secret", []string{"API_TOKEN[1+1]=confidential"}, []string{"API_TOKEN[<REDACTED>]=<REDACTED>"}},
		{"variable subscript of a secret", []string{"API_TOKEN[$i]+=confidential"}, []string{"API_TOKEN[<REDACTED>]+=<REDACTED>"}},
		{"nested subscript of a secret", []string{"API_TOKEN[INDEX[0]]=confidential"}, []string{"API_TOKEN[<REDACTED>]=<REDACTED>"}},
		{"bracket that a quote hid in a subscript", []string{"API_TOKEN[tenant]]=confidential"}, []string{"API_TOKEN[<REDACTED>]=<REDACTED>"}},
		{"bracket that a quote hid in the subscript of an append", []string{"API_TOKEN[a]]+=confidential"}, []string{"API_TOKEN[<REDACTED>]+=<REDACTED>"}},
		{"secret word in a subscript that is not a name", []string{"OPTS[api key]=confidential"}, []string{"OPTS[<REDACTED>]=<REDACTED>"}},
		{"escaped open bracket in a subscript", []string{`API_TOKEN[\[]=confidential`}, []string{"API_TOKEN[<REDACTED>]=<REDACTED>"}},
		{"two subscript ends", []string{"ITEMS[a]]=b]=c"}, []string{"ITEMS[<REDACTED>]=<REDACTED>"}},
		{"two subscript ends with a secret query", []string{"OPTIONS[a]]=https://h/?token=abc]=def"}, []string{"OPTIONS[<REDACTED>]=<REDACTED>"}},
		{"two subscript ends with a URL password", []string{"OPTIONS[a]]=https://user:$PW]=x@h"}, []string{"OPTIONS[<REDACTED>]=<REDACTED>"}},
		{"two subscript ends with an encoded secret query", []string{"OPTIONS[https://h/?t%6Fken[0]=confidential]=x"}, []string{"OPTIONS[<REDACTED>]=<REDACTED>"}},
		{"URL password with a bracket in a subscript", []string{"OPTIONS[https://user:$PW]=abc@h]=x"}, []string{"OPTIONS[<REDACTED>]=<REDACTED>"}},
		{"two subscript ends at the end of the word", []string{"ITEMS[a]=b]="}, []string{"ITEMS[<REDACTED>]="}},
		{"bracket and equals sign in the value of an element", []string{"ITEMS[0]=a]=b", "ITEMS[0]+=a]=b"}, []string{"ITEMS[<REDACTED>]=<REDACTED>", "ITEMS[<REDACTED>]=<REDACTED>"}},
		{"subscript with no end", []string{"A[https://user:pw@db=x"}, []string{"A[https://REDACTED@db=x"}},
		{"URL query in an array subscript", []string{"OPTIONS[https://h/?a=confidential]=x"}, []string{"OPTIONS[<REDACTED>]=x"}},
		{"secret URL query in an array subscript", []string{"OPTIONS[https://h/?token=abc]=x"}, []string{"OPTIONS[<REDACTED>]=<REDACTED>"}},
		{"equals sign in the password of an array subscript", []string{"OPTIONS[https://user:$PW=x@db]=x"}, []string{"OPTIONS[<REDACTED>]=x"}},
		{"text between a subscript and its equals sign", []string{"OPTIONS[a]https://user:pw@db=x"}, []string{"OPTIONS[a]https://REDACTED@db=x"}},
		{"subscript with no assignment", []string{"A[https://user:pw@db=x]"}, []string{"A[https://REDACTED@db=x]"}},
		{"secret pair in a compound value", []string{"ARGS=(--token=confidential)"}, []string{"ARGS=<REDACTED>"}},
		{"compound value with no secret stays", []string{"ARGS=(a b)"}, []string{"ARGS=(a b)"}},
		{"secret pair in a compound value with no end", []string{"ARGS=(--token=confidential"}, []string{"ARGS=<REDACTED>"}},
		{"bracket in the value of a secret pair", []string{"--token=a[0]"}, []string{"--token=<REDACTED>"}},
		{"URL with an element in its query", []string{"https://user:pw@h/?a[0]=1"}, []string{"https://REDACTED@h/?a[0]=1"}},
		{"underscore split", []string{"--api_key", "s3cr3t"}, []string{"--api_key", "<REDACTED>"}},
		{"access token split", []string{"--access_token", "s3cr3t"}, []string{"--access_token", "<REDACTED>"}},
		{"split values", []string{"--token", "sk-secret", "--API-KEY", "k", "--port", "8080"}, []string{"--token", "<REDACTED>", "--API-KEY", "<REDACTED>", "--port", "8080"}},
		{"github token pair", []string{"--github-token=ghp-abc"}, []string{"--github-token=<REDACTED>"}},
		{"api token split", []string{"--api-token", "abc"}, []string{"--api-token", "<REDACTED>"}},
		{"bearer flag", []string{"--oauth2Bearer", "abc"}, []string{"--oauth2Bearer", "<REDACTED>"}},
		{"header no space", []string{"mcp-remote", "https://mcp.example.com/sse", "--header", "Authorization:Bearer abc"}, []string{"mcp-remote", "https://mcp.example.com/sse", "--header", "Authorization:<REDACTED>"}},
		{"header with space", []string{"--header", "Authorization: Bearer abc"}, []string{"--header", "Authorization: <REDACTED>"}},
		{"header of any name", []string{"--header", "X-Tenant: acme"}, []string{"--header", "X-Tenant: <REDACTED>"}},
		{"header name and value apart", []string{"--headers", "X-API-Key", "abc", "--port", "1"}, []string{"--headers", "X-API-Key", "<REDACTED>", "--port", "1"}},
		{"header with its value apart", []string{"--header", "X-API-Key:", "abc", "--port", "1"}, []string{"--header", "X-API-Key:<REDACTED>", "<REDACTED>", "--port", "1"}},
		{"header name as the last argument", []string{"--headers", "X-API-Key"}, []string{"--headers", "X-API-Key"}},
		{"header name with a dot and its value apart", []string{"--headers", "X.Api.Key", "abc"}, []string{"--headers", "<REDACTED>", "<REDACTED>"}},
		{"header name with a plus and its value apart", []string{"--headers", "X+Key", "abc"}, []string{"--headers", "<REDACTED>", "<REDACTED>"}},
		{"header value with no name", []string{"--header", "Bearer abc"}, []string{"--header", "<REDACTED>"}},
		{"header token with a colon", []string{"--header", "Bearer abc:def"}, []string{"--header", "<REDACTED>"}},
		{"header pair token with a colon", []string{"--header=Bearer abc:def"}, []string{"--header=<REDACTED>"}},
		{"header line with a dotted name", []string{"--header", "X.Api.Key: abc"}, []string{"--header", "<REDACTED>"}},
		{"dotted header name with its value apart", []string{"--header", "X.Api.Key:", "abc"}, []string{"--header", "<REDACTED>", "<REDACTED>"}},
		{"header pair", []string{"--header=Authorization: Bearer abc"}, []string{"--header=Authorization: <REDACTED>"}},
		{"curl header", []string{"-H", "X-API-Key: abc"}, []string{"-H", "X-API-Key: <REDACTED>"}},
		{"curl header attached to the flag", []string{"-HX-Tenant:abc"}, []string{"-HX-Tenant:<REDACTED>"}},
		{"short flag with no header", []string{"-Hv"}, []string{"-Hv"}},
		{"token attached to the curl header flag", []string{"-HBearer abc:def"}, []string{"-H<REDACTED>"}},
		{"header line in a list", []string{"a;X-Api-Key:abc;def"}, []string{"a;X-Api-Key:<REDACTED>;<REDACTED>"}},
		{"connection string with the marker as its password", []string{"Host=db;Pwd=<REDACTED>;tail"}, []string{"Host=db;Pwd=<REDACTED>;<REDACTED>"}},
		{"header line with the marker as its value in a list", []string{"a;X-Api-Key:<REDACTED>;tail"}, []string{"a;X-Api-Key:<REDACTED>;<REDACTED>"}},
		{"attached curl header with the marker as its value in a list", []string{"a;-HX-Tenant:<REDACTED>;tail"}, []string{"a;-HX-Tenant:<REDACTED>;<REDACTED>"}},
		{"ampersand and pair in a connection string secret", []string{"Host=db;Secret=k&9=Lp"}, []string{"Host=db;Secret=<REDACTED>"}},
		{"comma and pair in a connection string secret", []string{"Host=db;Secret=ab,c=d;Database=x"}, []string{"Host=db;Secret=<REDACTED>;Database=x"}},
		{"comma and pair in a secret of a query list", []string{"a=1&token=abc,d=e"}, []string{"a=1&token=<REDACTED>"}},
		{"named pair after a secret in a list", []string{"A=1,TOKEN=x,DEBUG=1"}, []string{"A=1,TOKEN=<REDACTED>,DEBUG=1"}},
		{"header flag with no value", []string{"--print-headers", "--port", "8080"}, []string{"--print-headers", "--port", "8080"}},
		{"header line", []string{"Authorization: Basic dXNlcjpwYXNz=="}, []string{"Authorization: <REDACTED>"}},
		{"docker env", []string{"run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=abc", "-e", "GITHUB_HOST"}, []string{"run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=<REDACTED>", "-e", "GITHUB_HOST"}},
		{"env pair", []string{"--env=SLACK_BOT_TOKEN=abc"}, []string{"--env=SLACK_BOT_TOKEN=<REDACTED>"}},
		{"env list", []string{"--env=REGION=eu,API_TOKEN=abc"}, []string{"--env=REGION=eu,API_TOKEN=<REDACTED>"}},
		{"secret with a comma in a list", []string{"--env=A=1,PASSWORD=p,ss"}, []string{"--env=A=1,PASSWORD=<REDACTED>,<REDACTED>"}},
		{"connection string", []string{"--connection-string", "Uid=sa;Pwd=abc"}, []string{"--connection-string", "Uid=sa;Pwd=<REDACTED>"}},
		{"secret with a semicolon in a connection string", []string{"Host=db;Pwd=a;b"}, []string{"Host=db;Pwd=<REDACTED>;<REDACTED>"}},
		{"connection string with a question mark in the password", []string{"Uid=sa;Pwd=abc?x"}, []string{"Uid=sa;Pwd=<REDACTED>"}},
		{"connection string with a hash in the password", []string{"Host=db;Pwd=abc#x"}, []string{"Host=db;Pwd=<REDACTED>"}},
		{"jdbc url with a query", []string{"jdbc:postgresql://db/app?user=u&password=abc"}, []string{"jdbc:postgresql://db/app?user=u&password=REDACTED"}},        // trufflehog:ignore
		{"jdbc url with properties", []string{"jdbc:sqlserver://db:1433;user=sa;password=abc"}, []string{"jdbc:sqlserver://db:1433;user=sa;password=<REDACTED>"}}, // trufflehog:ignore
		{"query with no scheme", []string{"localhost:3000/sse?token=abc"}, []string{"localhost:3000/sse?token=REDACTED"}},
		{"shell script", []string{"-c", "npx server --token abc"}, []string{"-c", "<REDACTED>"}},
		{"shell pipe", []string{"-c", "echo abc | server --token-stdin"}, []string{"-c", "<REDACTED>"}},
		{"shell variable", []string{"-c", "TOKEN=abc server"}, []string{"-c", "TOKEN=<REDACTED>"}},
		{"json text", []string{"--config", `{"apiKey":"abc"}`}, []string{"--config", "<REDACTED>"}},
		{"url in a pair", []string{"--db-url=postgres://user:***@db.example.com/app"}, []string{"--db-url=postgres://REDACTED@db.example.com/app"}}, // trufflehog:ignore
		{"url credentials", []string{"mcp-remote", "https://user:pw@mcp.example.com/sse"}, []string{"mcp-remote", "https://REDACTED@mcp.example.com/sse"}},
		{"url credentials in a text", []string{"-c", "psql postgres://user:***@db/app"}, []string{"-c", "psql postgres://REDACTED@db/app"}}, // trufflehog:ignore
		{"plain args", []string{"-y", "@safedep/mcp", "--port=8080", "server.js"}, []string{"-y", "@safedep/mcp", "--port=8080", "server.js"}},
		{"short flags", []string{"--log_level", "debug", "-h", "localhost:8080"}, []string{"--log_level", "debug", "-h", "localhost:8080"}},
		{"env name only", []string{"-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"}, []string{"-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"}},
		{"tool list", []string{"--tools=read,write"}, []string{"--tools=read,write"}},
		{"plain url", []string{"--sse", "https://mcp.example.com/sse?region=eu"}, []string{"--sse", "https://mcp.example.com/sse?region=eu"}},
		{"path with a space", []string{"/Users/me/Library/Application Support/Claude/ext/keychain/index.js"}, []string{"/Users/me/Library/Application Support/Claude/ext/keychain/index.js"}},
		{"npm scope in a url path", []string{"https://unpkg.com/@scope/pkg@1.0.0"}, []string{"https://unpkg.com/@scope/pkg@1.0.0"}},
		{"comma in a url path and in a secret query value", []string{"https://h/a,b?password=abc,def"}, []string{"https://h/a,b?password=REDACTED"}},
		{"escaped query key in a url with a comma in its path", []string{"https://h/a,b?region=eu&t%6Fken=abc"}, []string{"https://h/a,b?region=eu&t%6Fken=REDACTED"}},
		{"negated flag keeps the next argument", []string{"--no-auth", "https://mcp.example.com/sse"}, []string{"--no-auth", "https://mcp.example.com/sse"}},
		{"header flag that names a secret", []string{"--auth-header", "user:pass"}, []string{"--auth-header", "<REDACTED>"}},
		{"header flag that names a secret and takes a name", []string{"--auth-headers", "X-Key", "abc"}, []string{"--auth-headers", "<REDACTED>", "<REDACTED>"}},
		{"header line that starts with a hyphen", []string{"--header", "-X-Tenant:abc"}, []string{"--header", "-X-Tenant:<REDACTED>"}},
		{"dotted header line that starts with a hyphen", []string{"-H", "-a.b:abc"}, []string{"-H", "<REDACTED>"}},
		{"header line with a plus that starts with a hyphen", []string{"-H", "-a+b:abc"}, []string{"-H", "<REDACTED>"}},
		{"header line with a plus in its secret name", []string{"X+Api+Key: confidential"}, []string{"<REDACTED>"}},
		{"header line with white space before the colon of its secret name", []string{"X-API-Key : confidential"}, []string{"<REDACTED>"}},
		{"header line with white space before its secret name", []string{"\tX-API-Key: confidential"}, []string{"<REDACTED>"}},
		{"header line with white space that starts with a hyphen", []string{"-H", "-X-Api-Key : abc"}, []string{"-H", "<REDACTED>"}},
		{"header line with white space in a name that starts with a hyphen", []string{"--header", "-X Tenant: abc"}, []string{"--header", "<REDACTED>"}},
		{"flag with no colon after a header flag", []string{"-H", "--verbose", "https://h/sse"}, []string{"-H", "--verbose", "https://h/sse"}},
		{"flag with a colon after a boolean header flag", []string{"--show-header", "--listen=0.0.0.0:8080"}, []string{"--show-header", "--listen=0.0.0.0:8080"}},
		{"negated header flag keeps the next argument", []string{"--no-headers", "https://mcp.example.com/sse"}, []string{"--no-headers", "https://mcp.example.com/sse"}},
		{"disabled flag keeps the next argument", []string{"--disable-auth", "a", "--skip-auth", "b"}, []string{"--disable-auth", "a", "--skip-auth", "b"}},
		{"a flag that holds a secret word hides its value", []string{"--max-tokens", "4096"}, []string{"--max-tokens", "<REDACTED>"}},
		{"secret under the depth limit", []string{strings.Repeat("a=", 10) + "TOKEN=abc"}, []string{strings.Repeat("a=", 5) + "<REDACTED>"}},
		{"url credentials under the depth limit", []string{"--env=A=B=C=D=https://user:pw@db/app"}, []string{"--env=A=B=C=D=https://REDACTED@db/app"}},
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

// One user can write an MCP config that root reads with --all-users. A long
// argument of nested pairs must not stall the audit.
func TestRedactorArgsTakesLinearTime(t *testing.T) {
	arg := strings.Repeat("a=", 400_000)
	r := newRedactor(nil)
	start := time.Now()
	assert.Equal(t, []string{arg}, r.args([]string{arg}))
	assert.Less(t, time.Since(start), 2*time.Second)
}

// A long command line must not stall the audit either, with many secrets in
// literal $( words or with many subscripts after a long name.
func TestRedactorCommandTakesLinearTime(t *testing.T) {
	subscripts := strings.Repeat("a", 100_000) + strings.Repeat("[x]", 100_000)
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"literal substitutions", strings.Repeat("--token '$(' ", 200_000), strings.Repeat("--token <REDACTED> ", 200_000)},
		{"subscripts after a long name", subscripts, subscripts},
		{"compound values after two subscript ends", strings.Repeat("A[x]=()", 100_000), "A[<REDACTED>]=<REDACTED>"},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			assert.Equal(t, tc.want, r.command(tc.in))
			assert.Less(t, time.Since(start), 2*time.Second)
		})
	}
}

// Some agents take a whole command line as the command. The name of the
// server stays, and its secrets go.
func TestRedactorCommandKeepsTheServer(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"command", "npx", "npx"},
		{"command line", "npx -y server --token abc", "npx -y server --token <REDACTED>"},
		{"path with a space", "/opt/My Auth/bin/server", "/opt/My Auth/bin/server"},
		{"quoted path stays as it is", `node '/opt/My Auth/server.js' --port 1`, `node '/opt/My Auth/server.js' --port 1`},
		{"env prefix", "env API_KEY=abc server", "env API_KEY=<REDACTED> server"},
		{"append assignment", "API_TOKEN+=confidential server", "API_TOKEN+=<REDACTED> server"},
		{"array element assignment", "env KEYS[0]=abc server", "env KEYS[0]=<REDACTED> server"},
		{"append to an array element", "env KEYS[0]+=abc server", "env KEYS[0]+=<REDACTED> server"},
		{"URL credentials in an array subscript", "env OPTIONS[https://user:pw@db]=x server", "env OPTIONS[<REDACTED>]=x server"},
		{"arithmetic subscript of a secret", "env API_TOKEN[1+1]=confidential server", "env API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"white space in an array subscript", "API_TOKEN[1 + 1]=confidential; server", "API_TOKEN[<REDACTED>]=<REDACTED>; server"},
		{"nested subscript of a secret", "API_TOKEN[INDEX[0]]=confidential server", "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"white space in a nested subscript", "API_TOKEN[INDEX[1 + 0] + 1]=confidential server", "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"quoted open bracket in an array subscript", `API_TOKEN["[" 1]=confidential server --port 1`, "API_TOKEN[<REDACTED>]=<REDACTED> server --port 1"},
		{"quoted bracket stays in an array subscript", `API_TOKEN["]" 1]=confidential server`, "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"subscript after a word with a bracket", "env A=[x] API_TOKEN[1 + 1]=confidential server", "env A=[x] API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"secret word in a quoted subscript", `OPTS["api key"]=confidential; server`, "OPTS[<REDACTED>]=<REDACTED>; server"},
		{"secret query in the value after a quoted bracket", `OPTIONS["a]"]=https://h/?token=abc]=def server`, "OPTIONS[<REDACTED>]=<REDACTED> server"},
		{"URL password with a bracket after a quoted bracket", `OPTIONS["a]"]=https://user:$PW]=x@h server`, "OPTIONS[<REDACTED>]=<REDACTED> server"},
		{"URL password with a bracket in a quoted subscript", `OPTIONS["https://user:$PW]=abc@h"]=x server`, "OPTIONS[<REDACTED>]=<REDACTED> server"},
		{"encoded secret query in a quoted subscript", `OPTIONS["https://h/?t%6Fken[0]=confidential"]=x; server`, "OPTIONS[<REDACTED>]=<REDACTED>; server"},
		{"compound value after two subscript ends", "API_TOKEN[INDEX[0]=0]=(confidential) server", "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"two compound values of one element", `API_TOKEN[x]=()API_TOKEN[x]=(confidential) server`, "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"two compound appends to one element", `API_TOKEN[x]+=()API_TOKEN[x]+=(confidential) server`, "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"flag after a value and a paren", `OPTS=a(x)--token confidential`, `OPTS=a(x)--token <REDACTED>`},
		{"flag after two compound values", `OPTS=(a)(x)--token confidential`, `OPTS=(a)(x)--token <REDACTED>`},
		{"flag after a compound value and a subscript", `OPTS=(a)B[y]=(z)--token confidential`, `OPTS=(a)B[y]=(z)--token <REDACTED>`},
		{"compound value in a second word", `ITEMS[x]=() API_TOKEN=(confidential) server`, `ITEMS[x]=() API_TOKEN=<REDACTED> server`},
		{"compound append after two subscript ends", "API_TOKEN[INDEX[0]=0]+=(confidential) server", "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"quoted open bracket alone in an array subscript", `API_TOKEN["["]=confidential server`, "API_TOKEN[<REDACTED>]=<REDACTED> server"},
		{"quoted bracket in an array subscript", `API_TOKEN["tenant]"]=confidential; server`, "API_TOKEN[<REDACTED>]=<REDACTED>; server"},
		{"locale quotes around a secret flag", `server $"--api-key" confidential --port 1`, `server $"--api-key" <REDACTED> --port 1`},
		{"dollar before a closing quote is text", `server "a$" --token abc`, `server "a$" --token <REDACTED>`},
		{"bracket at the start of a word is a word", "server [ --token abc ] --port 1", "server [ --token <REDACTED> ] --port 1"},
		{"bracket in quotes is text", `server "a[b" --token abc`, `server "a[b" --token <REDACTED>`},
		{"URL query in an array subscript", "env OPTIONS[https://h/?a=confidential]=x server", "env OPTIONS[<REDACTED>]=x server"},
		{"secret URL query in an array subscript", "env OPTIONS[https://h/?token=abc]=x server", "env OPTIONS[<REDACTED>]=<REDACTED> server"},
		{"equals sign in the password of an array subscript", "env OPTIONS[https://user:$PW=x@db]=x server", "env OPTIONS[<REDACTED>]=x server"},
		{"quoted value", `env API_KEY="a b" server`, "env API_KEY=<REDACTED> server"},
		{"quoted header", `npx mcp-remote https://x/sse --header "Authorization: Bearer abc"`, `npx mcp-remote https://x/sse --header "Authorization: <REDACTED>"`},
		{"single quoted header", `curl -H 'X-API-Key: abc' https://x`, `curl -H "X-API-Key: <REDACTED>" https://x`},
		{"shell script", `sh -c 'server --token abc'`, "sh -c <REDACTED>"},
		{"escaped space in a secret", `server --token abc\ def`, "server --token <REDACTED>"},
		{"escaped space in a variable", `env API_KEY=a\ b server`, "env API_KEY=<REDACTED> server"},
		{"escaped quote in a header", `server --header "X-API-Key: a\"b c" --port 1`, `server --header "X-API-Key: <REDACTED>" --port 1`},
		{"windows path keeps its text", `C:\Program Files\nodejs\npx.cmd -y server --token abc`, `C:\Program Files\nodejs\npx.cmd -y server --token <REDACTED>`},
		{"line continuation in a variable", "env API_KE\\\nY=abc server", "env API_KEY=<REDACTED> server"},
		{"line continuation in a flag", "server --tok\\\nen abc", "server --tok\\\nen <REDACTED>"},
		{"line continuation between words", "server --token \\\n abc", "server --token \\\n <REDACTED>"},
		{"backslash and newline in single quotes stay", "env 'API_KE\\\nY=abc' server", "env 'API_KE\\\nY=abc' server"},
		{"command substitution in a secret", "server --token $(printf abc) --port 1", "server --token <REDACTED> --port 1"},
		{"backquote substitution in a secret", "server --token `printf abc` --port 1", "server --token <REDACTED> --port 1"},
		{"quoted parenthesis in a command substitution", `server --token $(echo "(" ")" abc) --port 1`, "server --token <REDACTED> --port 1"},
		{"header after a quoted command substitution", `server --name "$(printf x)" --header "X-Tenant: abc"`, `server --name "$(printf x)" --header "X-Tenant: <REDACTED>"`},
		{"escaped quote in ANSI-C quotes in a secret", `server --token $'abc\' confidential' --port 1`, "server --token <REDACTED> --port 1"},
		{"subshell in a command substitution", "server --token $( (printf abc); printf confidential) --port 1", "server --token <REDACTED> --port 1"},
		{"subshell in a quoted command substitution", `server --token "$( (printf a); printf "abc def" )" --port 1`, "server --token <REDACTED> --port 1"},
		{"quoted parenthesis in a quoted command substitution", `server --name "$(printf ")")" --header "X-Tenant: abc"`, `server --name "$(printf ")")" --header "X-Tenant: <REDACTED>"`},
		{"dollar and parenthesis in single quotes", "server --name '$(' --token abc", "server --name '$(' --token <REDACTED>"},
		{"hex escape in ANSI-C quotes in a header line", `server --header $'X-Api-Key\x3aabc'`, "server --header X-Api-Key:<REDACTED>"},
		{"hex escape of two digits in ANSI-C quotes", `server --header $'X-Api-Key\x3a3abc'`, "server --header X-Api-Key:<REDACTED>"},
		{"hex escape in ANSI-C quotes in a flag", `server $'--tok\x65n' abc --port 1`, `server $'--tok\x65n' <REDACTED> --port 1`},
		{"octal escape in ANSI-C quotes in a flag", `server $'--tok\145n' abc --port 1`, `server $'--tok\145n' <REDACTED> --port 1`},
		{"unicode escape in ANSI-C quotes in a flag", `server $'--tok\u65n' abc --port 1`, `server $'--tok\u65n' <REDACTED> --port 1`},
		{"long unicode escape in ANSI-C quotes in a flag", `server $'--tok\U00000065n' abc --port 1`, `server $'--tok\U00000065n' <REDACTED> --port 1`},
		{"NUL escape in ANSI-C quotes in a flag", `server $'--to\0\token'ken abc`, `server $'--to\0\token'ken <REDACTED>`},
		{"unknown escape in ANSI-C quotes keeps its backslash", `server $'--to\ken' abc`, `server $'--to\ken' abc`},
		{"dollar and parenthesis in ANSI-C quotes", "server --name $'$(' --token abc", "server --name $'$(' --token <REDACTED>"},
		{"parenthesis with no substitution", "(server --name a) --token abc", "(server --name a) --token <REDACTED>"},
		{"assignment in a subshell", "(API_TOKEN=confidential server)", "(API_TOKEN=<REDACTED> server)"},
		{"assignment after a pipe", "true|API_TOKEN=confidential server", "true|API_TOKEN=<REDACTED> server"},
		{"assignment after an or", "true||API_TOKEN=confidential server", "true||API_TOKEN=<REDACTED> server"},
		{"flag after a pipe", "server|--token abc", "server|--token <REDACTED>"},
		{"flag in a subshell", "(--token abc)", "(--token <REDACTED>)"},
		{"redirection after a secret", "server --token abc>log", "server --token <REDACTED>>log"},
		{"redirection glued to a secret flag", "server --token>log confidential", "server --token>log <REDACTED>"},
		{"redirection between a secret flag and its value", "server --token 2>/dev/null confidential", "server --token 2>/dev/null <REDACTED>"},
		{"redirection with no number between a secret flag and its value", "server --token >/dev/null confidential", "server --token >/dev/null <REDACTED>"},
		{"duplicated descriptor between a secret flag and its value", "server --token 2>&1 confidential", "server --token 2>&1 <REDACTED>"},
		{"new descriptor between a secret flag and its value", "server --token {fd_1}>/dev/null confidential", "server --token {fd_1}>/dev/null <REDACTED>"},
		{"flag name in braces before a redirection", "server --token {a-b}>/dev/null confidential", "server --token <REDACTED>>/dev/null confidential"},
		{"number in braces before a redirection", "server --token {1a}>/dev/null confidential", "server --token <REDACTED>>/dev/null confidential"},
		{"open brace before a redirection", "server --token {fd>/dev/null confidential", "server --token <REDACTED>>/dev/null confidential"},
		{"empty braces before a redirection", "server --token {}>/dev/null confidential", "server --token <REDACTED>>/dev/null confidential"},
		{"quoted number before a redirection is an argument", `server --token "2">log`, "server --token <REDACTED>>log"},
		{"redirection target after a secret flag stays", "server --token >/dev/null", "server --token >/dev/null"},
		{"secret flag after a redirection", "server >log --token abc", "server >log --token <REDACTED>"},
		{"here-string with a secret pair", "server <<<token=confidential", "server <<<token=<REDACTED>"},
		{"compound assignment", "API_TOKEN=(confidential) server", "API_TOKEN=<REDACTED> server"},
		{"compound assignment before a semicolon", "API_TOKEN=(confidential); server", "API_TOKEN=<REDACTED>; server"},
		{"compound assignment with white space", "API_TOKEN=(abc confidential) server", "API_TOKEN=<REDACTED> server"},
		{"parameter expansion with white space", "API_TOKEN=${VALUE:-abc confidential} server", "API_TOKEN=<REDACTED> server"},
		{"parameter expansion with operators", "API_TOKEN=${VALUE:-a;b)c|confidential} server", "API_TOKEN=<REDACTED> server"},
		{"parameter expansion after a secret flag", "server --token ${VALUE:-abc confidential} --port 1", "server --token <REDACTED> --port 1"},
		{"quoted brace stays in a parameter expansion", `API_TOKEN=${VALUE:-"a}" confidential} server`, "API_TOKEN=<REDACTED> server"},
		{"escaped brace stays in a parameter expansion", `API_TOKEN=${VALUE:-a\} confidential} server`, "API_TOKEN=<REDACTED> server"},
		{"paren in a parameter expansion", "API_TOKEN=${VALUE:-(a confidential} server", "API_TOKEN=<REDACTED> server"},
		{"parameter expansion in a command substitution", "server --token $(printf %s ${VALUE:-a) confidential}) --port 1", "server --token <REDACTED> --port 1"},
		{"arithmetic expansion with white space", "API_TOKEN=$[1 + 2]confidential server", "API_TOKEN=<REDACTED> server"},
		{"command substitution after a joined line", "server --token $\\\n(printf abc) --port 1", "server --token <REDACTED> --port 1"},
		{"command substitution after two joined lines", "server --token $\\\n\\\n(printf abc) --port 1", "server --token <REDACTED> --port 1"},
		{"process substitution after a joined line", "server --token <\\\n(printf abc) --port 1", "server --token <REDACTED> --port 1"},
		{"output process substitution after a joined line", "server --token >\\\n(cat abc) --port 1", "server --token <REDACTED> --port 1"},
		{"parameter expansion after a joined line", "API_TOKEN=$\\\n{VALUE:-a confidential} server", "API_TOKEN=<REDACTED> server"},
		{"arithmetic expansion after a joined line", "API_TOKEN=$\\\n[1 + 2]confidential server", "API_TOKEN=<REDACTED> server"},
		{"ANSI-C quotes after a joined line", "server $\\\n'--tok\\x65n' confidential", "server $\\\n'--tok\\x65n' <REDACTED>"},
		{"locale quotes after a joined line", "server $\\\n\"--api-key\" confidential", "server $\\\n\"--api-key\" <REDACTED>"},
		{"joined line in single quotes", "server '$\\\n(' --token confidential", "server '$\\\n(' --token <REDACTED>"},
		{"escaped dollar before a bracket in a subscript", `API_TOKEN[\$[x] tail]=confidential; server`, "API_TOKEN[<REDACTED>]=<REDACTED>; server"},
		{"escaped dollar before a paren in a command substitution", `server --token $(printf \$(a b) confidential) --port 1`, "server --token <REDACTED> --port 1"},
		{"subscript in an arithmetic expansion", "server --token $[a[1 + 1] + 1]confidential --port 1", "server --token <REDACTED> --port 1"},
		{"brace closes a parameter expansion", "API_TOKEN=${VALUE:-{a} b", "API_TOKEN=<REDACTED> b"},
		{"secret pair in a compound value", "ARGS=(--token=confidential); server", "ARGS=<REDACTED>; server"},
		{"line continuation in a descriptor", "server --token 2\\\n>x confidential", "server --token 2\\\n>x <REDACTED>"},
		{"process substitution after a secret flag", "server --token <(printf %s confidential) --port 1", "server --token <REDACTED> --port 1"},
		{"output process substitution after a secret flag", "server --token >(cat confidential) --port 1", "server --token <REDACTED> --port 1"},
		{"process substitution in a secret pair", "server --token=<(printf confidential)", "server --token=<REDACTED>"},
		{"quoted process substitution is text", `server "<(" --token abc`, `server "<(" --token <REDACTED>`},
		{"compound assignment with no secret stays", "ARGS=(a b) server --token abc", "ARGS=(a b) server --token <REDACTED>"},
		{"quoted pipe stays in a word", `server --name "a|--token" abc`, `server --name "a|--token" abc`},
		{"case pattern in a command substitution", "server --token $(case x in x) printf confidential;; esac) --port 1", "server --token <REDACTED> <REDACTED>"},
		{"case pattern in a process substitution", "server --token <(case x in x) printf confidential;; esac) --port 1", "server --token <REDACTED> <REDACTED>"},
		{"case pattern in an output process substitution", "server --token >(case x in x) cat confidential;; esac) --port 1", "server --token <REDACTED> <REDACTED>"},
		{"case pattern after a joined line", "server --token $\\\n(case x in x) printf confidential;; esac) --port 1", "server --token <REDACTED> <REDACTED>"},
		{"case pattern in a process substitution after a joined line", "server --token <\\\n(case x in x) printf confidential;; esac) --port 1", "server --token <REDACTED> <REDACTED>"},
		{"case pattern in a pair", "server --token=$(case x in x) printf confidential;; esac) --port 1", "server --token=<REDACTED> <REDACTED>"},
		{"case pattern in a quoted command substitution", `server --token "$(case x in x) printf "abc def";; esac)" --port 1`, "server --token <REDACTED> <REDACTED>"},
		{"command substitution with no secret before a parenthesis", `server --name $(printf a) --label "(b)" --token abc`, `server --name $(printf a) --label "(b)" --token <REDACTED>`},
		{"secret before a parenthesis", `server --token abc --label "(b)"`, `server --token <REDACTED> --label "(b)"`},
		{"attached curl header in a command", "curl -HX-Tenant:abc https://h/sse", "curl -HX-Tenant:<REDACTED> https://h/sse"},
		{"empty", "", ""},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.command(tc.in))
		})
	}
}

// A shell decodes the escapes of $'...' before a server reads its flags. vet
// must read the same text, or a flag such as $'--tok\x65n' keeps its secret.
// Each want is the output of bash in a UTF-8 locale.
func TestShellWordsDecodesANSIEscapesAsBash(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{`$'a\tb'`, "a\tb"},
		{`$'\e'`, "\x1b"},
		{`$'\x41'`, "A"},
		{`$'\x4'`, "\x04"},
		{`$'\x414'`, "A4"},
		{`$'\xg'`, `\xg`},
		{`$'\101'`, "A"},
		{`$'\1014'`, "A4"},
		{`$'\u263a1'`, "\u263a1"},
		{`$'\U0001F6001'`, "\U0001F6001"},
		{`$'\cA'`, "\x01"},
		{`$'\c'`, `\c`},
		{`$'\\'`, `\`},
		{`$'\''`, `'`},
		{`$'\"'`, `"`},
		{`$'\?'`, `?`},
		{`$'\z'`, `\z`},
		{`$'a\0b'c`, "ac"},
		{`$'a\x00b'c`, "ac"},
		{`$'a\u0000b'c`, "ac"},
		{`$'a\c@b'c`, "ac"},
		{`$'a\0\'b'c`, "ac"},
		{`$'a\0b'$'c'`, "ac"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			words := shellWords(tc.in)
			require.Len(t, words, 1)
			assert.Equal(t, tc.want, words[0].text)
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
		{"url query key", []string{"https://h/sse?license=L1"}, []string{"https://h/sse?license=REDACTED"}, []string{"https://h/sse?license=L1"}},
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
		{"password that url.Parse refuses", "postgres://user:p%zz@db/app", "postgres://REDACTED@db/app"}, // trufflehog:ignore
		{"password with a hash", "postgres://user:pa#ss@db/app", "postgres://REDACTED@db/app"},           // trufflehog:ignore
		{"password with a slash", "postgres://user:pa/ss@db/app", "postgres://REDACTED@db/app"},          // trufflehog:ignore
		{"password with a question mark", "postgres://user:pa?ss@db/app", "postgres://REDACTED@db/app"},  // trufflehog:ignore
		{"secret query", "https://mcp.example.com/sse?api_key=abc&region=eu", "https://mcp.example.com/sse?api_key=REDACTED&region=eu"},
		{"secret query of a url that url.Parse refuses", "https://mcp.example.com/a%zz/sse?token=abc", "https://mcp.example.com/a%zz/sse?token=REDACTED"},
		{"escaped query key", "https://h/sse?t%6Fken=abc", "https://h/sse?t%6Fken=REDACTED"},
		{"secret fragment", "https://h/cb#access_token=abc&state=s", "https://h/cb#access_token=REDACTED&state=s"},
		{"secret fragment after a query", "https://h/cb?state=s#access_token=abc", "https://h/cb?state=s#access_token=REDACTED"},
		{"question mark in a secret query value", "https://h/sse?password=a?b", "https://h/sse?password=REDACTED"},
		{"hash after a secret query value", "https://h/sse?password=a#b", "https://h/sse?password=REDACTED#REDACTED"},
		{"query in a fragment route", "https://h/#/r?token=x", "https://h/#/r?token=REDACTED"},
		{"query order stays", "https://h/sse?b=2&token=x&a=a%20b", "https://h/sse?b=2&token=REDACTED&a=a%20b"},
		{"query pair after a semicolon", "https://h/sse?region=eu;token=x", "https://h/sse?region=eu;token=REDACTED"},
		{"semicolon and pair in a secret query value", "https://h/sse?token=abc;region=confidential&b=1", "https://h/sse?token=REDACTED;REDACTED&b=1"},
		{"nameless part after a secret query value", "https://h/sse?token=abc&def&b=1", "https://h/sse?token=REDACTED&REDACTED&b=1"},
		{"query part with no name before a secret", "https://h/sse?flag&token=x", "https://h/sse?flag&token=REDACTED"},
		{"query key that does not unescape", "https://h/sse?token%zz=abc", "https://h/sse?token%zz=REDACTED"},
		{"no secret", "https://mcp.example.com/sse?region=eu", "https://mcp.example.com/sse?region=eu"},
		{"not a URL", "server.js", "server.js"},
		{"empty", "", ""},
	}
	r := newRedactor(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.url(tc.in))
		})
	}
}

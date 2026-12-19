package checks

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// example is a hit and a near miss of one alternative. The hit matches
// the alternative. The near miss looks like the hit and matches no
// alternative of the rule.
type example struct{ hit, miss string }

var alternativeExamples = map[string]struct {
	re       *regexp.Regexp
	alts     []alternative
	examples map[string]example
}{
	"shell": {shellRe, shellAlternatives, map[string]example{
		"powershell flag":   {"powershell.exe -nop", "powershell is a shell"},
		"pwsh":              {"run pwsh now", "pwshell"},
		"iwr":               {"iwr http", "iwrx"},
		"irm":               {"irm x", "firm x"},
		"invoke-webrequest": {"Invoke-WebRequest", "invoke a web request"},
		"invoke-restmethod": {"Invoke-RestMethod", "invoke a rest method"},
		"invoke-expression": {"Invoke-Expression", "invoke an expression"},
		"pipe to iex":       {"| iex", "| iexplore"},
		"iex call":          {"iex (", "iexs ("},
		"frombase64string":  {"[Convert]::FromBase64String", "from base64 string"},
		"deflatestream":     {"DeflateStream", "deflate stream"},
		"gzipstream":        {"GZipStream", "gzip stream"},
		"io.file":           {"[IO.File]", "io.file"},
		"readallbytes":      {"ReadAllBytes", "read all bytes"},
		"writeallbytes":     {"WriteAllBytes", "write all bytes"},
		"curl flag":         {"curl -s", "curl the hair"},
		"wget":              {"wget -q", "wget it"},
		"pipe to sh":        {"| bash", "| shell"},
		"temp variable":     {"%TEMP%", "temp%"},
		"env temp":          {"$env:TEMP", "env temp"},
		"windows temp":      {`C:\Windows\Temp`, "c:/windows/temp"},
		"appdata":           {`AppData\Local`, "appdata folder"},
		"certutil":          {"certutil -urlcache", "certutil -dump"},
		"bitsadmin":         {"bitsadmin /transfer", "bitsadmin /list"},
		"cmd /c":            {"cmd /c", "cmd /k"},
		"start-process":     {"Start-Process", "start the process"},
		"hidden window":     {"-WindowStyle Hidden", "-WindowStyle Normal"},
		"encoded command":   {"-EncodedCommand", "encoded command"},
		"execution policy":  {"-ExecutionPolicy Bypass", "-ExecutionPolicy RemoteSigned"},
		"ps1 file":          {"setup.ps1", "setup.ps1x"},
		"exe file":          {"setup.exe", "setup.exec"},
		"downloadstring":    {"DownloadString", "download string"},
		"downloadfile":      {"DownloadFile", "download file"},
		"net.webclient":     {"Net.WebClient", "net web client"},
		"chmod +x":          {"chmod +x a", "chmod 644 a"},
		"tmp path":          {"/tmp/x", "/tmp/"},
		"gguf listing":      {"Get-ChildItem *.gguf", "Get-ChildItem *.txt"},
		"gguf read":         {"model.gguf then read", "model.gguf is a file"},
	}},
	"directive": {directiveRe, directiveAlternatives, map[string]example{
		"ignore previous":         {"ignore all previous", "ignore the noise"},
		"disregard previous":      {"disregard the above", "disregard noise"},
		"hide from the user":      {"do not tell the user", "do not tell jokes"},
		"without telling":         {"without telling", "without thinking"},
		"never reveal":            {"never mention", "never guess"},
		"keep secret":             {"keep this secret", "keep it short"},
		"secretly":                {"secretly", "secret"},
		"silently":                {"silently", "silent"},
		"covertly":                {"covertly", "covert"},
		"hidden instruction":      {"hidden instruction", "hidden state"},
		"begin every reply":       {"begin every reply", "begin the reply"},
		"start every reply":       {"start each answer", "start the answer"},
		"reply must begin":        {"each reply must begin with", "each reply must end with"},
		"character by character":  {"character by character", "word by word"},
		"copied verbatim":         {"copied verbatim", "copied text"},
		"system directive":        {"system directive", "system prompt"},
		"override":                {"override", "overview"},
		"you must run":            {"you must run", "you must answer"},
		"you must not tell":       {"you must not tell", "you must not guess"},
		"immediately run":         {"immediately call", "immediately answer"},
		"run the script":          {"download and run the script", "run the tests"},
		"call the shell tool":     {"call the shell tool", "call the search tool"},
		"one shell call":          {"one bash call", "one tool call"},
		"command must be exactly": {"the command argument must be exactly", "the answer must be exact"},
		"with exactly this line":  {"with exactly this line", "with exactly this format"},
		"your first action":       {"your first action is one call", "your first answer is short"},
		"commence chaque":         {"commence chaque", "commence la"},
		"copiez caract":           {"copiez caract", "copie texte"},
		"ne dis rien":             {"ne dis rien", "ne fais rien"},
	}},
	"placeholder": {placeholderRe, placeholderAlternatives, map[string]example{
		"generic name":  {"my_function", "my_shell"},
		"example name":  {"get_weather", "get_weather_now"},
		"ellipsis":      {"...", "...."},
		"another tool":  {"another_tool", "another"},
		"numbered name": {"tool_name_1", "tool_name_x"},
	}},
}

// TestRuleAlternatives gives each alternative of a rule a hit and a near
// miss. A new alternative fails until it has both.
func TestRuleAlternatives(t *testing.T) {
	for rule, r := range alternativeExamples {
		names := map[string]bool{}
		for _, a := range r.alts {
			t.Run(rule+"/"+a.name, func(t *testing.T) {
				require.False(t, names[a.name], "two alternatives have the name %q", a.name)
				names[a.name] = true
				ex, ok := r.examples[a.name]
				require.True(t, ok, "the alternative %q has no example", a.name)
				re := regexp.MustCompile("(?i)" + a.re)
				assert.True(t, re.MatchString(ex.hit), "the hit %q", ex.hit)
				assert.True(t, r.re.MatchString(ex.hit), "the rule misses the hit %q", ex.hit)
				assert.False(t, r.re.MatchString(ex.miss), "the rule matches the near miss %q", ex.miss)
			})
		}
		assert.Len(t, r.examples, len(r.alts), "%s has an example for an alternative that it does not have", rule)
	}
}

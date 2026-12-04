package use

import (
	"path"
	"slices"
	"strings"
)

// thirdPartyDirs hold code of another project or example code. The code
// index already skips vendor and node_modules.
var thirdPartyDirs = []string{"third_party", "external", "testdata", "fixtures", "examples"}

var thirdParty = Check{
	Name: "thirdParty",
	Run: func(s Site) (string, bool) {
		dirs := strings.Split(path.Dir(s.File), "/")
		return "third-party or example path", slices.ContainsFunc(dirs, func(d string) bool { return slices.Contains(thirdPartyDirs, d) })
	},
}

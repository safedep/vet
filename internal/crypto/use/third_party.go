package use

import (
	"path"
	"slices"
	"strings"
)

// thirdPartyDirs hold code of another project or example code, in any
// part of the path. The code index already skips vendor and node_modules.
var thirdPartyDirs = []string{"third_party", "testdata", "fixtures", "examples"}

// topThirdPartyDirs hold code of another project only as the first part of
// the path. A deeper external directory is often first-party code that
// talks to another system.
var topThirdPartyDirs = []string{"external"}

var thirdParty = Check{
	Name: "thirdParty",
	Run: func(s Site) (string, bool) {
		dirs := strings.Split(path.Dir(s.File), "/")
		ok := slices.Contains(topThirdPartyDirs, dirs[0]) || slices.ContainsFunc(dirs, func(d string) bool { return slices.Contains(thirdPartyDirs, d) })
		return "third-party or example path", ok
	},
}

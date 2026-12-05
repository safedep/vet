// Package use tells a security use of crypto from another use, as a test
// or a checksum. A check can only lower the severity of a crypto finding.
// No check raises one.
package use

// Use is the use of a crypto call.
type Use string

const (
	Security    Use = "security"
	NotSecurity Use = "not-security"
)

// Site is one crypto call with the facts that the checks read.
type Site struct {
	File, Function, Algorithm, Operation string
	// NotSecurity is true when the call says that it is not a security
	// use, as usedforsecurity=False.
	NotSecurity bool
	// Test is true for a call in a test file.
	Test bool
}

// Check is one crypto use check.
type Check struct {
	Name string
	// Run returns a reason when the site is not a security use.
	Run func(Site) (reason string, ok bool)
}

// All are the crypto use checks, in the order that Of runs them.
var All = []Check{declared, testFile, thirdParty, checksum}

// Of returns the use of a site, with the reason of the first check that
// finds another use.
func Of(s Site) (Use, string) {
	for _, c := range All {
		if reason, ok := c.Run(s); ok {
			return NotSecurity, reason
		}
	}
	return Security, ""
}

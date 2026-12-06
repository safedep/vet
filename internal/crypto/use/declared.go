package use

var declared = Check{
	Name: "declared",
	Run: func(s Site) (string, bool) {
		return "the call says usedforsecurity=False", s.NotSecurity
	},
}

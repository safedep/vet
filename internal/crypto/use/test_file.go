package use

var testFile = Check{
	Name: "testFile",
	Run: func(s Site) (string, bool) {
		return "test file", s.Test
	},
}

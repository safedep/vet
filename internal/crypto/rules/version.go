package rules

// Version is the version of the rule data. Raise it with each change to a
// YAML file of this package. The report names it, so a reader knows which
// rules judged a scan.
const Version = 6

// Hashes holds the hash of the rule data at each version.
// TestRulesVersionMatchesTheData fails when the data does not give the
// hash of Version, and prints the row to add. Never edit an old row.
var Hashes = map[int]string{
	1: "22358f832430d0f9b83d52201322df57c072724b00c2be5ccfca62730602fb4c",
	2: "77a7c876bb442f6ffe58116d8f1edf9633579b282912b71fdbb6dcd08aaeee4e",
	3: "f9109cade1f2ed6d6a6575ab793bcd9bf6afc275fb5627f569288b22dad01763",
	4: "e1d7c1f1304e3bafab1d2bd7142355c0166908975a460eff476edaea56bfdeed",
	5: "a580d25d5e9197e264b90246b70379e0f6f3f903abd120a2bc02e81751bd8701",
	6: "d37f8e6fd63c364d7fab050a564f6ec5c4fd266da1a1c4a2a5b4eddd3d125318",
}

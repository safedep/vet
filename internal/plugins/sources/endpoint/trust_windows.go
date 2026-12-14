package endpoint

// rootOnly trusts no folder on Windows. Windows has no owner uid that vet
// checks, so vet fences each machine-wide npm folder by its real path.
func rootOnly(string) bool { return false }

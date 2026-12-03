package view

import "fmt"

// FormatError is a part whose bytes break the rules of its format, or hold
// a field over a limit of vet. A loader rejects such a file or reads it in
// its own way, so a check reports it and never takes the part as clean.
type FormatError struct {
	Format string
	// Offset is the byte offset of the field in the part.
	Offset int64
	Reason string
	// Limit marks a field over a reference limit of vet, such as a header
	// of 200 MB, and not a broken rule of the format.
	Limit bool
}

func (e *FormatError) Error() string {
	return fmt.Sprintf("%s at offset %d: %s", e.Format, e.Offset, e.Reason)
}

// Region is a byte range of a part, such as the bytes after the declared
// data of a weights file.
type Region struct {
	Offset int64
	Len    int64
}

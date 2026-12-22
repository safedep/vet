package report

import (
	"bytes"
	"crypto/sha256"
	"slices"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"google.golang.org/protobuf/encoding/protowire"
)

// The field numbers that the content digest reads in the bytes of a record,
// as the comment of CloudReportTrailer.content_digest names them.
const (
	wireRecordPackage      protowire.Number = 2
	wirePackageInsight     protowire.Number = 16
	wirePackagePrevInsight protowire.Number = 20
	wireInsightDownloads   protowire.Number = 7
	wireInsightStars       protowire.Number = 11
)

// contentDigest is the content_digest of the trailer: the SHA-256 of the
// sorted SHA-256 of each kept record. SafeDep Cloud computes it again from
// the stream and refuses a report with another value, so the steps follow
// the contract byte for byte. It reads the record bytes as the writer
// wrote them, and never encodes a record again.
type contentDigest struct {
	hashes [][sha256.Size]byte
}

// add takes record, the bytes of rec in its frame. The digest leaves out the
// records that describe the run: the control titles, the entry points and
// the diagnostics. It also leaves out the registry counters of a package,
// which change each day.
func (d *contentDigest) add(record []byte, rec *cloudreportv1.CloudReportRecord) {
	switch rec.WhichRecord() {
	case cloudreportv1.CloudReportRecord_ControlName_case,
		cloudreportv1.CloudReportRecord_EntryPoints_case,
		cloudreportv1.CloudReportRecord_Diagnostic_case:
		return
	}
	if rec.HasPackage() {
		record = rewriteFields(record, wireRecordPackage, func(pkg []byte) []byte {
			pkg = rewriteFields(pkg, wirePackageInsight, withoutCounters)
			return rewriteFields(pkg, wirePackagePrevInsight, withoutCounters)
		})
	}
	d.hashes = append(d.hashes, sha256.Sum256(record))
}

// sum sorts the hashes as unsigned bytes and returns the SHA-256 of them,
// written one after the other.
func (d *contentDigest) sum() []byte {
	slices.SortFunc(d.hashes, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	for _, x := range d.hashes {
		h.Write(x[:])
	}
	return h.Sum(nil)
}

// withoutCounters drops the downloads and the stars of an Insight, and keeps
// each other byte.
func withoutCounters(insight []byte) []byte {
	out := make([]byte, 0, len(insight))
	for len(insight) > 0 {
		number, _, n := protowire.ConsumeField(insight)
		if n < 0 {
			return append(out, insight...)
		}
		if number != wireInsightDownloads && number != wireInsightStars {
			out = append(out, insight[:n]...)
		}
		insight = insight[n:]
	}
	return out
}

// rewriteFields returns b with the value of each length-delimited field
// number replaced by rewrite of it, with its new length. Each other byte
// keeps its order.
func rewriteFields(b []byte, number protowire.Number, rewrite func([]byte) []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeField(b)
		if n < 0 {
			return append(out, b...)
		}
		if num != number || typ != protowire.BytesType {
			out = append(out, b[:n]...)
			b = b[n:]
			continue
		}
		_, _, tag := protowire.ConsumeTag(b)
		value, _ := protowire.ConsumeBytes(b[tag:])
		out = protowire.AppendTag(out, num, typ)
		out = protowire.AppendBytes(out, rewrite(value))
		b = b[n:]
	}
	return out
}

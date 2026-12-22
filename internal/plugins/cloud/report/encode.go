package report

import (
	"context"
	"fmt"
	"io"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"buf.build/go/protovalidate"
	"github.com/safedep/dry/log"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// frameRecord is the field number of the record of a CloudReportFrame.
const frameRecord protowire.Number = 2

// encode writes r to w as a cloud report: the header frame, a frame for each
// record and the trailer frame, in the format of protodelim. It returns the
// header, which the upload sends again.
func encode(ctx context.Context, r plugin.Report, w io.Writer) (*cloudreportv1.CloudReportHeader, error) {
	fw := &frameWriter{w: w}
	h := header(r.Header())
	if err := fw.header(h); err != nil {
		return nil, err
	}
	for _, rec := range runRecords(r.Header()) {
		if err := fw.record(rec); err != nil {
			return nil, err
		}
	}
	for rec, err := range r.Records(ctx) {
		if err != nil {
			return nil, err
		}
		for _, out := range records(rec) {
			if err := fw.record(out); err != nil {
				return nil, err
			}
		}
	}
	return h, fw.trailer(trailer(r.Trailer()))
}

// records maps one record of the vet report to the records of the cloud
// report. vet writes the records of a kind together, manifests first, so
// each record follows the record that it names.
func records(rec *report.Record) []*cloudreportv1.CloudReportRecord {
	one := func(b cloudreportv1.CloudReportRecord_builder) []*cloudreportv1.CloudReportRecord {
		return []*cloudreportv1.CloudReportRecord{b.Build()}
	}
	switch rec.Kind {
	case report.KindManifest:
		return []*cloudreportv1.CloudReportRecord{manifest(rec.Manifest)}
	case report.KindPackage:
		return packageRecords(rec.Package)
	case report.KindInventory:
		return one(cloudreportv1.CloudReportRecord_builder{InventoryItem: inventoryItem(rec.Inventory)})
	case report.KindCapability:
		return capabilityRecords(rec.Capability)
	case report.KindFinding:
		if p := rec.Finding.Subject.Package; p != nil && p.PURL == "" {
			log.Warnf("cloud report: vet leaves out the finding %s, because its package %s has no PURL", rec.Finding.ID, p.Name)
			return nil
		}
		return one(cloudreportv1.CloudReportRecord_builder{Finding: findingOf(rec.Finding)})
	case report.KindDiagnostic:
		return one(cloudreportv1.CloudReportRecord_builder{Diagnostic: diagnostic(rec.Diagnostic)})
	}
	return nil
}

// frameWriter writes the frames of one cloud report. It counts the records
// and takes the content digest of the bytes of each record, as the reader
// does.
type frameWriter struct {
	w       io.Writer
	records uint64
	digest  contentDigest
}

func (fw *frameWriter) header(h *cloudreportv1.CloudReportHeader) error {
	return fw.message(cloudreportv1.CloudReportFrame_builder{Header: h}.Build())
}

// record writes a record frame. The reader takes the digest of the record
// bytes in the frame, so the writer marshals the record once and wraps the
// same bytes in the frame.
func (fw *frameWriter) record(rec *cloudreportv1.CloudReportRecord) error {
	// A record shares its slices and maps with the vet report, and a saved
	// report gives the same values to each sink. The clamp writes into the
	// record, so it cuts a copy and the other sinks read the whole values.
	rec = proto.CloneOf(rec)
	frame := cloudreportv1.CloudReportFrame_builder{Record: rec}.Build()
	if err := check(frame); err != nil {
		return fmt.Errorf("record %d: %w", fw.records+1, err)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(rec)
	if err != nil {
		return err
	}
	fw.records++
	fw.digest.add(b, rec)
	return fw.write(protowire.AppendBytes(protowire.AppendTag(nil, frameRecord, protowire.BytesType), b))
}

// trailer writes the trailer frame with the record count and the content
// digest of the records that the writer wrote.
func (fw *frameWriter) trailer(t *cloudreportv1.CloudReportTrailer) error {
	t.SetRecordCount(fw.records)
	t.SetContentDigest(fw.digest.sum())
	return fw.message(cloudreportv1.CloudReportFrame_builder{Trailer: t}.Build())
}

func (fw *frameWriter) message(frame *cloudreportv1.CloudReportFrame) error {
	if err := check(frame); err != nil {
		return err
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(frame)
	if err != nil {
		return err
	}
	return fw.write(b)
}

func (fw *frameWriter) write(frame []byte) error {
	if _, err := fw.w.Write(protowire.AppendVarint(nil, uint64(len(frame)))); err != nil {
		return err
	}
	_, err := fw.w.Write(frame)
	return err
}

// check cuts each value of frame to the bounds of the contract, then runs
// the rules of the contract. A frame that still breaks a rule is a vet bug,
// and the reader would refuse the whole report.
func check(frame *cloudreportv1.CloudReportFrame) error {
	clamp(frame.ProtoReflect())
	if err := protovalidate.Validate(frame); err != nil {
		return fmt.Errorf("vet wrote a cloud report frame that breaks the rules of the contract: %w", err)
	}
	return nil
}

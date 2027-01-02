// Package palmdb implements native extraction for Palm OS PRC (Resource
// Database), PQA (Palm Query Application), and PDB (Palm Database) containers.
package palmdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize = 78
	prcRecSize = 10
	pdbRecSize = 8
	// Classic Mac / Palm epoch offset (1904-01-01 to 1970-01-01).
	palmEpochOffset = 2082844800
)

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "palmdb" }
func (f *Format) Name() string         { return "Palm OS Database (PRC/PDB/PQA)" }
func (f *Format) Extensions() []string { return []string{"prc", "pdb", "pqa"} }
func (f *Format) Headerless() bool     { return false }

type record struct {
	name    string
	offset  int64
	size    int64
	modTime time.Time
}

func isPrintable4CC(b []byte) bool {
	if len(b) != 4 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

func isKnownPDBTypeCreator(tc string) bool {
	switch tc {
	case "pqa clpr", "vIMGView", "TEXtREAd", "BOOKMOBI", "Data", "DATA":
		return true
	}
	return false
}

func palmTimestamp(v uint32) time.Time {
	if v == 0 {
		return time.Time{}
	}
	// Palm timestamps are seconds since 1904-01-01 (occasionally Unix epoch).
	if v > palmEpochOffset {
		return archtime.FromMac1904(v)
	}
	return time.Unix(int64(v), 0).UTC()
}

func sanitize4CC(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('_')
		}
	}
	return sb.String()
}

func parseArchive(r io.ReaderAt, size int64) ([]record, string, error) {
	if size < headerSize {
		return nil, "", errors.New("palmdb: file too short")
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, headerSize)
	if err != nil {
		return nil, "", err
	}

	// Name (0..31): NUL-terminated printable ASCII/Latin-1, non-empty.
	nul := bytes.IndexByte(hdr[:32], 0)
	if nul <= 0 {
		return nil, "", errors.New("palmdb: invalid database name")
	}
	for _, b := range hdr[:nul] {
		if b < 0x20 || b == 0x7F {
			return nil, "", errors.New("palmdb: non-printable database name")
		}
	}

	attribs := binary.BigEndian.Uint16(hdr[32:34])
	isPRC := (attribs & 0x0001) != 0
	modTS := binary.BigEndian.Uint32(hdr[40:44])
	appInfoOff := int64(binary.BigEndian.Uint32(hdr[52:56]))
	sortInfoOff := int64(binary.BigEndian.Uint32(hdr[56:60]))
	type4 := hdr[60:64]
	creator4 := hdr[64:68]
	nextListID := binary.BigEndian.Uint32(hdr[72:76])
	numRecs := int(binary.BigEndian.Uint16(hdr[76:78]))

	if !isPrintable4CC(type4) || !isPrintable4CC(creator4) {
		return nil, "", errors.New("palmdb: invalid type/creator 4CC")
	}
	if nextListID != 0 {
		return nil, "", errors.New("palmdb: non-zero nextRecordListID")
	}
	if numRecs == 0 {
		return nil, "", errors.New("palmdb: empty record list")
	}

	tc := string(type4) + string(creator4)
	variant := "PDB"
	if isPRC {
		variant = "PRC"
		// Require standard PRC type codes (or strict validation of all resource 4CCs below).
	} else {
		if !isKnownPDBTypeCreator(tc) {
			return nil, "", fmt.Errorf("palmdb: unrecognized PDB type/creator %q", tc)
		}
		if tc == "pqa clpr" {
			variant = "PQA"
		}
	}

	recSize := int64(pdbRecSize)
	if isPRC {
		recSize = prcRecSize
	}
	recTableEnd := int64(headerSize) + int64(numRecs)*recSize
	if recTableEnd > size {
		return nil, "", errors.New("palmdb: record table exceeds file size")
	}
	curPos := recTableEnd
	if appInfoOff != 0 {
		if appInfoOff < curPos || appInfoOff > size {
			return nil, "", errors.New("palmdb: invalid appInfo offset")
		}
		curPos = appInfoOff
	}
	if sortInfoOff != 0 {
		if sortInfoOff < curPos || sortInfoOff > size {
			return nil, "", errors.New("palmdb: invalid sortInfo offset")
		}
		curPos = sortInfoOff
	}

	recTable, err := archiveutil.ReadSlice(r, size, headerSize, int64(numRecs)*recSize)
	if err != nil {
		return nil, "", err
	}

	type rawRec struct {
		name   string
		offset int64
	}
	raws := make([]rawRec, numRecs)
	prevOff := curPos
	for i := 0; i < numRecs; i++ {
		e := recTable[i*int(recSize) : (i+1)*int(recSize)]
		if isPRC {
			rType := e[0:4]
			if !isPrintable4CC(rType) {
				return nil, "", fmt.Errorf("palmdb: invalid PRC resource 4CC at %d", i)
			}
			rID := binary.BigEndian.Uint16(e[4:6])
			off := int64(binary.BigEndian.Uint32(e[6:10]))
			if off < prevOff || off > size {
				return nil, "", fmt.Errorf("palmdb: non-monotonic PRC offset at %d", i)
			}
			prevOff = off
			raws[i] = rawRec{
				name:   fmt.Sprintf("%s_%04x.bin", sanitize4CC(rType), rID),
				offset: off,
			}
		} else {
			off := int64(binary.BigEndian.Uint32(e[0:4]))
			if off < prevOff || off > size {
				return nil, "", fmt.Errorf("palmdb: non-monotonic PDB offset at %d", i)
			}
			prevOff = off
			raws[i] = rawRec{
				name:   fmt.Sprintf("record_%04d.bin", i),
				offset: off,
			}
		}
	}

	modTime := palmTimestamp(modTS)
	usedNames := make(map[string]int, numRecs)
	recs := make([]record, 0, numRecs)
	for i, rr := range raws {
		var endOff int64
		if i+1 < numRecs {
			endOff = raws[i+1].offset
		} else {
			endOff = size
		}
		name := rr.name
		if cnt := usedNames[name]; cnt > 0 {
			name = fmt.Sprintf("%s_%d.bin", strings.TrimSuffix(name, ".bin"), cnt)
		}
		usedNames[rr.name]++
		recs = append(recs, record{
			name:    name,
			offset:  rr.offset,
			size:    endOff - rr.offset,
			modTime: modTime,
		})
	}
	return recs, variant, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	recs, variant, err := parseArchive(r, size)
	if err != nil || len(recs) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	recs, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(recs))
	for i, rec := range recs {
		out[i] = format.Entry{
			Name:           rec.name,
			Size:           rec.size,
			CompressedSize: rec.size,
			ModTime:        rec.modTime,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	recs, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, rec := range recs {
		if rec.size > 0 {
			if _, err := archiveutil.CheckOutputSize(rec.size, 0); err != nil {
				return fmt.Errorf("palmdb: %s: %w", rec.name, err)
			}
		}
		data, err := archiveutil.ReadSlice(r, size, rec.offset, rec.size)
		if err != nil {
			return fmt.Errorf("palmdb: %s: %w", rec.name, err)
		}
		entry := format.Entry{
			Name:           rec.name,
			Size:           rec.size,
			CompressedSize: rec.size,
			ModTime:        rec.modTime,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

package acb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements ACB v2.00c (Associative Coder of Buyanovsky) archive extraction,
// supporting FAST (0), NORMAL (1), and MAX (2) modes.
type Format struct{}

func (f *Format) ID() string           { return "acb" }
func (f *Format) Name() string         { return "ACB (Associative Coder of Buyanovsky)" }
func (f *Format) Extensions() []string { return []string{"acb"} }
func (f *Format) Headerless() bool     { return false }

type acbHeader struct {
	fmtCode uint32
	catLen  uint32
}

type acbRecord struct {
	path    string
	size    uint32
	modTime time.Time
}

func modeLabel(fmtCode uint32) string {
	switch fmtCode {
	case fmtFast:
		return "2.00c FAST"
	case fmtMax:
		return "2.00c MAX"
	default:
		return "2.00c NORMAL"
	}
}

func parseHeader(r io.ReaderAt, size int64) (acbHeader, error) {
	if size < 8 {
		return acbHeader{}, fmt.Errorf("acb: archive too small (%d bytes)", size)
	}
	var hdr [3]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return acbHeader{}, err
	}
	// Bit 7 of byte 1 is 1 for standalone archives; 0 denotes an external Taught-Channel context archive.
	if (hdr[1] & 0x80) == 0 {
		return acbHeader{}, fmt.Errorf("acb: context-dependent archive requires external context file")
	}
	fmtCode := uint32(hdr[2] >> 3)
	if fmtCode > fmtMax {
		return acbHeader{}, fmt.Errorf("acb: unsupported ACB format code %d (only 2.00c formats 0..2 supported)", fmtCode)
	}
	catLen := (uint32(hdr[2]&7) << 15) | (uint32(hdr[1]&0x7f) << 8) | uint32(hdr[0])
	if catLen < 10 || catLen > 0x3ffff {
		return acbHeader{}, fmt.Errorf("acb: invalid catalog length %d", catLen)
	}
	return acbHeader{fmtCode: fmtCode, catLen: catLen}, nil
}

func unpackStamp(stamp uint32) (dosDate, dosTime uint16) {
	dosDate |= uint16(((stamp >> 4) & 0x3f) << 9)
	dosDate |= uint16(((stamp >> 10) & 0x0f) << 5)
	dosDate |= uint16((stamp >> 14) & 0x1f)
	dosTime |= uint16(((stamp >> 19) & 0x1f) << 11)
	dosTime |= uint16(((stamp >> 24) & 0x3f) << 5)
	return dosDate, dosTime
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func parseCatalog(cat []byte, catLen uint32, strict bool) ([]acbRecord, uint64, error) {
	if uint32(len(cat)) < catLen {
		return nil, 0, fmt.Errorf("acb: decoded catalog truncated (%d < %d)", len(cat), catLen)
	}
	var recs []acbRecord
	var sumSizes uint64
	var pos uint32

	for pos < catLen {
		subEnd := bytes.IndexByte(cat[pos:catLen], 0)
		if subEnd < 0 {
			return nil, 0, fmt.Errorf("acb: unterminated subdirectory field at offset %d", pos)
		}
		subBytes := cat[pos : pos+uint32(subEnd)]
		nameStart := pos + uint32(subEnd) + 1
		if nameStart >= catLen {
			return nil, 0, fmt.Errorf("acb: truncated catalog filename at offset %d", pos)
		}
		nameEnd := bytes.IndexByte(cat[nameStart:catLen], 0)
		if nameEnd <= 0 {
			return nil, 0, fmt.Errorf("acb: invalid or empty filename at offset %d", pos)
		}
		nameBytes := cat[nameStart : nameStart+uint32(nameEnd)]

		recLen := uint32(subEnd) + uint32(nameEnd) + 9
		if pos+recLen > catLen {
			return nil, 0, fmt.Errorf("acb: truncated catalog record at offset %d", pos)
		}
		if !isPrintableASCII(subBytes) || !isPrintableASCII(nameBytes) {
			return nil, 0, fmt.Errorf("acb: non-printable filename bytes in catalog")
		}

		meta := cat[nameStart+uint32(nameEnd)+1 : pos+recLen]
		stamp := binary.LittleEndian.Uint32(meta[3:7])
		fsize := uint32(meta[0]) | (uint32(meta[1]) << 8) | (uint32(meta[2]) << 16) | ((stamp >> 30) << 24)

		dosDate, dosTime := unpackStamp(stamp)
		mt := archtime.FromDOSParts(dosDate, dosTime)
		if strict && (dosDate != 0 || dosTime != 0) && mt.IsZero() {
			return nil, 0, fmt.Errorf("acb: invalid DOS timestamp in catalog")
		}

		sub := strings.ReplaceAll(string(subBytes), "\\", "/")
		sub = strings.Trim(sub, "/")
		name := string(nameBytes)
		full := name
		if sub != "" {
			full = sub + "/" + name
		}

		recs = append(recs, acbRecord{
			path:    full,
			size:    fsize,
			modTime: mt,
		})
		sumSizes += uint64(fsize)
		pos += recLen
	}

	if len(recs) == 0 || pos != catLen {
		return nil, 0, fmt.Errorf("acb: catalog shape mismatch (pos=%d, catLen=%d, nrec=%d)", pos, catLen, len(recs))
	}
	if strict && sumSizes == 0 {
		return nil, 0, fmt.Errorf("acb: zero total archive size")
	}
	return recs, sumSizes, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	// Avoid large probe work on unrelated binary files whose 3-byte prefix happens to match.
	if hdr.catLen > 65535 {
		return format.ProbeResult{}
	}
	plen := size - 3
	if plen > int64(hdr.catLen)+16384 {
		plen = int64(hdr.catLen) + 16384
	}
	payload := make([]byte, plen)
	if _, err := r.ReadAt(payload, 3); err != nil {
		return format.ProbeResult{}
	}

	eng := newEngine()
	cat, err := eng.decode(payload, hdr.catLen, hdr.fmtCode, true)
	if err != nil {
		return format.ProbeResult{}
	}
	if _, _, err := parseCatalog(cat, hdr.catLen, true); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    modeLabel(hdr.fmtCode),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, size-3)
	if _, err := r.ReadAt(payload, 3); err != nil {
		return nil, err
	}

	eng := newEngine()
	cat, err := eng.decode(payload, hdr.catLen, hdr.fmtCode, true)
	if err != nil {
		return nil, err
	}
	recs, _, err := parseCatalog(cat, hdr.catLen, false)
	if err != nil {
		return nil, err
	}

	method := "ACB " + modeLabel(hdr.fmtCode)
	entries := make([]format.Entry, len(recs))
	for i, rec := range recs {
		entries[i] = format.Entry{
			Name:    rec.path,
			Size:    int64(rec.size),
			ModTime: rec.modTime,
			Method:  method,
		}
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	payload := make([]byte, size-3)
	if _, err := r.ReadAt(payload, 3); err != nil {
		return err
	}

	eng := newEngine()

	// Pass 1: decode catalog (first-pass window includes +256-byte margin).
	cat, err := eng.decode(payload, hdr.catLen, hdr.fmtCode, true)
	if err != nil {
		return fmt.Errorf("acb: catalog decode: %w", err)
	}
	recs, sumSizes, err := parseCatalog(cat, hdr.catLen, false)
	if err != nil {
		return err
	}

	total64 := uint64(hdr.catLen) + sumSizes
	if total64 > 0x7fffffff {
		return fmt.Errorf("acb: archive total size %d exceeds limit", total64)
	}
	dataSize := uint32(total64)

	// Pass 2: decode full stream (catalog + concatenated member payloads) with clean window.
	txt, err := eng.decode(payload, dataSize, hdr.fmtCode, false)
	if err != nil {
		return fmt.Errorf("acb: data decode: %w", err)
	}
	if uint32(len(txt)) < dataSize {
		return fmt.Errorf("acb: decoded stream truncated (%d < %d)", len(txt), dataSize)
	}

	method := "ACB " + modeLabel(hdr.fmtCode)
	off := hdr.catLen
	for _, rec := range recs {
		if uint64(off)+uint64(rec.size) > uint64(dataSize) {
			return fmt.Errorf("acb: member %q exceeds decoded stream bounds", rec.path)
		}
		memberData := txt[off : off+rec.size]
		entry := format.Entry{
			Name:    rec.path,
			Size:    int64(rec.size),
			ModTime: rec.modTime,
			Method:  method,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(memberData)); err != nil {
			return err
		}
		off += rec.size
	}
	return nil
}

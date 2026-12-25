package ar7

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	ar7MaxPreambleScan = 64 * 1024
	ar7MaxDecodedProbe = 512
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Timothy R. Erickson's AR7 (v1.0–v1.2)
// 7-bit e-mailable ASCII archives (.ar7), which wrap an LHA (-lh0-/-lh5-) stream
// in a 3-bank printable-ASCII transport encoding.
type Format struct{}

func (f *Format) ID() string           { return "ar7" }
func (f *Format) Name() string         { return "AR7 E-mailable Archive" }
func (f *Format) Extensions() []string { return []string{"ar7"} }
func (f *Format) Headerless() bool     { return false }

func acceptAR7Method(m string) bool {
	return m == "-lh0-" || m == "-lh5-"
}

// findDataStart locates the first line beginning with ',' (AR7's start-of-data
// marker line) within scanLimit bytes and returns the offset immediately after
// that line's newline. Returns -1 if no valid 7-bit marker line is found.
func findDataStart(raw []byte) int {
	atLineStart := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0 || c > 0x7F {
			return -1
		}
		if c == ',' && atLineStart {
			nl := bytes.IndexByte(raw[i:], '\n')
			if nl < 0 {
				return -1
			}
			// Verify the marker line itself is 7-bit ASCII.
			for j := i; j < i+nl; j++ {
				if raw[j] == 0 || raw[j] > 0x7F {
					return -1
				}
			}
			return i + nl + 1
		}
		atLineStart = (c == '\n')
	}
	return -1
}

// decodeAR7Stream decodes AR7's 3-bank 7-bit ASCII transport encoding (derived
// from AR7.EXE 1.2) into raw LHA archive bytes:
//   - '!' (0x21) -> bank 0: byte = ch - 0x24 (0x00..0x5A)
//   - '"' (0x22) -> bank 1: byte = ch + 0x26 (0x4A..0xA4)
//   - '#' (0x23) -> bank 2: byte = ch + 0x81 (0xA5..0xFF)
//   - Characters outside 0x24..0x7E (e.g. CR/LF/whitespace) are ignored.
//
// If limit > 0, decoding stops once limit bytes have been produced.
func decodeAR7Stream(src []byte, limit int) []byte {
	capHint := len(src)
	if limit > 0 && limit < capHint {
		capHint = limit
	}
	out := make([]byte, 0, capHint)
	bank := byte(0)

	for _, c := range src {
		switch c {
		case '!':
			bank = 0
			continue
		case '"':
			bank = 1
			continue
		case '#':
			bank = 2
			continue
		}
		if c < 0x24 || c > 0x7E {
			continue
		}
		var b byte
		switch bank {
		case 0:
			b = c - 0x24
		case 1:
			b = c + 0x26
		default:
			b = c + 0x81
		}
		out = append(out, b)
		if limit > 0 && len(out) >= limit {
			return out
		}
	}
	return out
}

func decodeArchivePayload(r io.ReaderAt, size int64) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("ar7: empty input")
	}
	raw := make([]byte, size)
	if _, err := r.ReadAt(raw, 0); err != nil {
		return nil, err
	}
	dataOff := findDataStart(raw)
	if dataOff < 0 || dataOff >= len(raw) {
		return nil, fmt.Errorf("ar7: start-of-archive ',' marker line not found")
	}
	return decodeAR7Stream(raw[dataOff:], 0), nil
}

func parseAR7(r io.ReaderAt, size int64) ([]byte, []lzhuf.Member, error) {
	bin, err := decodeArchivePayload(r, size)
	if err != nil {
		return nil, nil, err
	}
	members, err := lzhuf.ParseLHAMembers(bytes.NewReader(bin), int64(len(bin)), acceptAR7Method)
	if err != nil {
		return nil, nil, fmt.Errorf("ar7: %w", err)
	}
	for i := range members {
		members[i].Name = strings.ReplaceAll(members[i].Name, "\\", "/")
	}
	return bin, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 32 {
		return format.ProbeResult{}
	}
	scanLen := size
	if scanLen > ar7MaxPreambleScan+ar7MaxDecodedProbe*2 {
		scanLen = ar7MaxPreambleScan + ar7MaxDecodedProbe*2
	}
	head := make([]byte, scanLen)
	if _, err := r.ReadAt(head, 0); err != nil {
		return format.ProbeResult{}
	}
	dataOff := findDataStart(head)
	if dataOff < 0 || dataOff >= len(head) {
		return format.ProbeResult{}
	}

	// Decode enough of the first LHA header to verify header size, 8-bit sum, and method.
	sample := decodeAR7Stream(head[dataOff:], ar7MaxDecodedProbe)
	if len(sample) < 23 {
		return format.ProbeResult{}
	}
	hdrSize := int(sample[0])
	if hdrSize < 21 || 2+hdrSize > len(sample) {
		return format.ProbeResult{}
	}
	hdr := sample[2 : 2+hdrSize]
	if hdr[18] > 1 {
		return format.ProbeResult{}
	}
	var sum byte
	for _, b := range hdr {
		sum += b
	}
	if sum != sample[1] {
		return format.ProbeResult{}
	}
	method := string(hdr[0:5])
	if !acceptAR7Method(method) {
		return format.ProbeResult{}
	}
	fnLen := int(hdr[19])
	if 20+fnLen > len(hdr) {
		return format.ProbeResult{}
	}

	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "AR7 1.x"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseAR7(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(members))
	for i, m := range members {
		entries[i] = format.Entry{
			Name:           m.Name,
			Size:           m.OrigSize,
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			Method:         m.Method,
			CRC:            uint32(m.CRC16),
			HasCRC:         m.HasCRC,
		}
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	bin, members, err := parseAR7(r, size)
	if err != nil {
		return err
	}
	br := bytes.NewReader(bin)
	for _, m := range members {
		if err := lzhuf.ExtractMember(br, m, sink); err != nil {
			return fmt.Errorf("ar7: %w", err)
		}
	}
	return nil
}

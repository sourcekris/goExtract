// Package btoa implements extraction for Unix btoa (Ascii85) encoded files,
// supporting both classic "xbtoa Begin" and newer "xbtoa5" framing with
// size and E/S/R checksum verification.
package btoa

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const maxProbeBytes = 8 << 10

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Unix btoa archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "btoa" }
func (f *Format) Name() string         { return "Unix btoa (Ascii85)" }
func (f *Format) Extensions() []string { return []string{"btoa", "ab", "a85"} }
func (f *Format) Headerless() bool     { return false }

type decodedBtoa struct {
	name    string
	data    []byte
	variant string
}

func defaultOutputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".btoa", ".a85", ".ab"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func parseEndLine(line string) (size int64, hasChecks bool, wantE, wantS, wantR uint32, err error) {
	fields := strings.Fields(line)
	// Expected: xbtoa End N <decSize> <hexSize> E <hexE> S <hexS> R <hexR>
	if len(fields) < 4 || fields[0] != "xbtoa" || fields[1] != "End" || fields[2] != "N" {
		return 0, false, 0, 0, 0, fmt.Errorf("btoa: malformed End line")
	}
	size, err = strconv.ParseInt(fields[3], 10, 64)
	if err != nil || size < 0 {
		return 0, false, 0, 0, 0, fmt.Errorf("btoa: invalid size %q", fields[3])
	}
	if len(fields) >= 11 && fields[5] == "E" && fields[7] == "S" && fields[9] == "R" {
		e, e1 := strconv.ParseUint(fields[6], 16, 32)
		s, e2 := strconv.ParseUint(fields[8], 16, 32)
		r, e3 := strconv.ParseUint(fields[10], 16, 32)
		if e1 == nil && e2 == nil && e3 == nil {
			return size, true, uint32(e), uint32(s), uint32(r), nil
		}
	}
	return size, false, 0, 0, 0, nil
}

func decodeBtoa(r io.ReaderAt, size int64, origName string) (*decodedBtoa, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 4096), 1<<20)

	inBody := false
	isNew := false
	var headerName string
	var out bytes.Buffer
	var cbuf [5]byte
	cbufCount := 0

	flushGroup := func(limit int64) error {
		if cbufCount == 0 {
			return nil
		}
		var val uint64
		for i := 0; i < 5; i++ {
			var d uint64 = 84
			if i < cbufCount {
				d = uint64(cbuf[i])
			}
			val = val*85 + d
		}
		if val > 0xffffffff {
			return fmt.Errorf("btoa: base85 group overflow")
		}
		var b [4]byte
		b[0] = byte(val >> 24)
		b[1] = byte(val >> 16)
		b[2] = byte(val >> 8)
		b[3] = byte(val)
		nEmit := cbufCount - 1
		if nEmit > 4 {
			nEmit = 4
		}
		for i := 0; i < nEmit; i++ {
			if limit >= 0 && int64(out.Len()) >= limit {
				break
			}
			out.WriteByte(b[i])
		}
		cbufCount = 0
		return nil
	}

	pushDigit := func(d byte) error {
		if cbufCount == 5 {
			if err := flushGroup(-1); err != nil {
				return err
			}
			if int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
				return fmt.Errorf("btoa: output exceeds safety limit")
			}
		}
		cbuf[cbufCount] = d
		cbufCount++
		return nil
	}

	foundEnd := false
	var wantSize int64
	var hasChecks bool
	var wantE, wantS, wantR uint32

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if !inBody {
			if strings.HasPrefix(line, "xbtoa Begin") {
				inBody = true
				isNew = false
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					headerName = fields[2]
				}
				continue
			}
			if strings.HasPrefix(line, "xbtoa5 ") {
				inBody = true
				isNew = true
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					headerName = fields[2]
				}
				continue
			}
			continue
		}

		if strings.HasPrefix(line, "xbtoa End") {
			var err error
			wantSize, hasChecks, wantE, wantS, wantR, err = parseEndLine(line)
			if err != nil {
				return nil, err
			}
			foundEnd = true
			break
		}

		if len(line) == 0 {
			continue
		}
		dataLen := len(line)
		if isNew {
			dataLen-- // trailing per-line checksum char
		}
		for i := 0; i < dataLen; i++ {
			ch := line[i]
			switch {
			case ch >= '!' && ch <= 'u':
				if err := pushDigit(ch - '!'); err != nil {
					return nil, err
				}
			case ch == 'z':
				for k := 0; k < 5; k++ {
					if err := pushDigit(0); err != nil {
						return nil, err
					}
				}
			case ch == 'y' && isNew:
				// Four ASCII spaces 0x20202020 in base85: [10, 27, 53, 67, 43]
				for _, d := range [5]byte{0x0a, 0x1b, 0x35, 0x43, 0x2b} {
					if err := pushDigit(d); err != nil {
						return nil, err
					}
				}
			case ch == ' ' || ch == '\t':
				continue
			default:
				return nil, fmt.Errorf("btoa: invalid character 0x%02x", ch)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("btoa: read error: %w", err)
	}
	if !inBody || !foundEnd {
		return nil, fmt.Errorf("btoa: missing xbtoa Begin/End framing")
	}
	if _, err := archiveutil.CheckOutputSize(wantSize, 0); err != nil {
		return nil, fmt.Errorf("btoa: %w", err)
	}
	if err := flushGroup(wantSize); err != nil {
		return nil, err
	}
	raw := out.Bytes()
	if int64(len(raw)) > wantSize && int64(len(raw))-wantSize <= 3 {
		raw = raw[:wantSize]
	}
	if int64(len(raw)) != wantSize {
		return nil, fmt.Errorf("btoa: size mismatch (got %d, want %d)", len(raw), wantSize)
	}
	if hasChecks {
		var ceor, csum, crot uint32
		upd := func(c byte) {
			ceor ^= uint32(c)
			csum += uint32(c) + 1
			if crot&0x80000000 != 0 {
				crot = (crot << 1) + 1
			} else {
				crot <<= 1
			}
			crot += uint32(c)
		}
		for _, c := range raw {
			upd(c)
		}
		// Classic Unix btoa updates E/S/R over the 4-byte zero-padded block;
		// newer implementations update over the exact unpadded length. Accept either.
		matchUnpadded := (ceor&0xff) == (wantE&0xff) && csum == wantS && crot == wantR
		if !matchUnpadded {
			pad := (4 - (len(raw) % 4)) % 4
			for i := 0; i < pad; i++ {
				upd(0)
			}
			if (ceor&0xff) != (wantE&0xff) || csum != wantS || crot != wantR {
				return nil, fmt.Errorf("btoa: checksum mismatch (got E=%x S=%x R=%x, want E=%x S=%x R=%x)",
					ceor&0xff, csum, crot, wantE&0xff, wantS, wantR)
			}
		}
	}

	name := defaultOutputName(origName)
	if headerName != "" {
		if cleaned, err := archiveutil.CleanName([]byte(headerName)); err == nil && cleaned != "" {
			name = cleaned
		}
	}
	variant := "btoa"
	if isNew {
		variant = "btoa5"
	}
	return &decodedBtoa{
		name:    name,
		data:    raw,
		variant: variant,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 30 {
		return format.ProbeResult{}
	}
	scanLen := size
	if scanLen > maxProbeBytes {
		scanLen = maxProbeBytes
	}
	buf, err := archiveutil.ReadSlice(r, size, 0, scanLen)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(buf), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "xbtoa Begin") {
			variant = "btoa"
			break
		}
		if strings.HasPrefix(line, "xbtoa5 ") {
			variant = "btoa5"
			break
		}
	}
	if variant == "" {
		return format.ProbeResult{}
	}
	// Confirm an "xbtoa End N " trailer exists near EOF.
	tailLen := size
	if tailLen > maxProbeBytes {
		tailLen = maxProbeBytes
	}
	tail, err := archiveutil.ReadSlice(r, size, size-tailLen, tailLen)
	if err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Contains(tail, []byte("xbtoa End N ")) {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	dec, err := decodeBtoa(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           dec.name,
		Size:           int64(len(dec.data)),
		CompressedSize: size,
		Method:         dec.variant,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	dec, err := decodeBtoa(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           dec.name,
		Size:           int64(len(dec.data)),
		CompressedSize: size,
		Method:         dec.variant,
	}, bytes.NewReader(dec.data))
}

// Package yenc implements extraction for Usenet yEnc (=ybegin ... =yend)
// single-part encoded files with size and IEEE CRC-32 verification.
package yenc

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"io"
	"strconv"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const maxProbeBytes = 8 << 10

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Usenet yEnc encoded files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "yenc" }
func (f *Format) Name() string         { return "yEnc Usenet Encoding" }
func (f *Format) Extensions() []string { return []string{"yenc", "ync"} }
func (f *Format) Headerless() bool     { return false }

type yHeader struct {
	name     string
	origSize int64
	isPart   bool
}

func parseYBegin(line string) (*yHeader, error) {
	if !strings.HasPrefix(line, "=ybegin ") {
		return nil, fmt.Errorf("yenc: missing =ybegin prefix")
	}
	rest := line[len("=ybegin "):]
	nameIdx := strings.Index(rest, "name=")
	if nameIdx < 0 {
		return nil, fmt.Errorf("yenc: missing name= field")
	}
	rawName := strings.TrimSpace(rest[nameIdx+5:])
	name, err := archiveutil.CleanName([]byte(rawName))
	if err != nil || name == "" {
		name = "yenc.out"
	}
	var origSize int64 = -1
	isPart := false
	for _, tok := range strings.Fields(rest[:nameIdx]) {
		if eq := strings.IndexByte(tok, '='); eq > 0 {
			k, v := tok[:eq], tok[eq+1:]
			switch k {
			case "size":
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("yenc: invalid size %q", v)
				}
				origSize = n
			case "part":
				isPart = true
			}
		}
	}
	if origSize < 0 {
		return nil, fmt.Errorf("yenc: missing size= field")
	}
	return &yHeader{
		name:     name,
		origSize: origSize,
		isPart:   isPart,
	}, nil
}

func decodeYEnc(r io.ReaderAt, size int64) (*yHeader, []byte, error) {
	if size <= 0 || size > archiveutil.DefaultMaxMemberBytes*2 {
		return nil, nil, fmt.Errorf("yenc: invalid input size %d", size)
	}
	raw, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return nil, nil, err
	}

	// Scan lines preserving exact raw byte values in the binary body.
	pos := 0
	nextLine := func() ([]byte, bool) {
		if pos >= len(raw) {
			return nil, false
		}
		start := pos
		for pos < len(raw) && raw[pos] != '\n' {
			pos++
		}
		end := pos
		if pos < len(raw) && raw[pos] == '\n' {
			pos++
		}
		if end > start && raw[end-1] == '\r' {
			end--
		}
		return raw[start:end], true
	}

	var hdr *yHeader
	for {
		ln, ok := nextLine()
		if !ok {
			return nil, nil, fmt.Errorf("yenc: missing =ybegin header")
		}
		if bytes.HasPrefix(ln, []byte("=ybegin ")) {
			hdr, err = parseYBegin(string(ln))
			if err != nil {
				return nil, nil, err
			}
			break
		}
	}
	if _, err := archiveutil.CheckOutputSize(hdr.origSize, 0); err != nil {
		return nil, nil, fmt.Errorf("yenc: %w", err)
	}

	var out bytes.Buffer
	if hdr.origSize > 0 && !hdr.isPart {
		out.Grow(int(hdr.origSize))
	}

	var endLine []byte
	for {
		ln, ok := nextLine()
		if !ok {
			return nil, nil, fmt.Errorf("yenc: missing =yend trailer")
		}
		if bytes.HasPrefix(ln, []byte("=ypart ")) {
			continue
		}
		if bytes.HasPrefix(ln, []byte("=yend ")) {
			endLine = ln
			break
		}
		for i := 0; i < len(ln); i++ {
			b := ln[i]
			if b == '=' {
				i++
				if i >= len(ln) {
					return nil, nil, fmt.Errorf("yenc: dangling escape byte at end of line")
				}
				b = ln[i] - 64
			}
			out.WriteByte(b - 42)
		}
		if int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
			return nil, nil, fmt.Errorf("yenc: decoded size exceeds safety limit")
		}
	}

	var endSize int64 = -1
	var hasCRC bool
	var wantCRC uint32
	for _, tok := range strings.Fields(string(endLine[len("=yend "):])) {
		if eq := strings.IndexByte(tok, '='); eq > 0 {
			k, v := tok[:eq], tok[eq+1:]
			switch k {
			case "size":
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
					endSize = n
				}
			case "crc32":
				if !hdr.isPart {
					if c, err := strconv.ParseUint(v, 16, 32); err == nil {
						wantCRC = uint32(c)
						hasCRC = true
					}
				}
			case "pcrc32":
				if hdr.isPart {
					if c, err := strconv.ParseUint(v, 16, 32); err == nil {
						wantCRC = uint32(c)
						hasCRC = true
					}
				}
			}
		}
	}

	data := out.Bytes()
	if endSize >= 0 && int64(len(data)) != endSize {
		return nil, nil, fmt.Errorf("yenc: size mismatch (got %d, want %d)", len(data), endSize)
	}
	if !hdr.isPart && int64(len(data)) != hdr.origSize {
		return nil, nil, fmt.Errorf("yenc: header size mismatch (got %d, want %d)", len(data), hdr.origSize)
	}
	if hasCRC {
		if got := crc32.ChecksumIEEE(data); got != wantCRC {
			return nil, nil, fmt.Errorf("yenc: CRC-32 mismatch (got %08x, want %08x)", got, wantCRC)
		}
	}
	return hdr, data, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 24 {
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
	foundBegin := false
	for _, ln := range bytes.Split(buf, []byte("\n")) {
		ln = bytes.TrimSuffix(ln, []byte("\r"))
		if bytes.HasPrefix(ln, []byte("=ybegin ")) {
			if _, err := parseYBegin(string(ln)); err == nil {
				foundBegin = true
				break
			}
		}
	}
	if !foundBegin {
		return format.ProbeResult{}
	}
	tailLen := size
	if tailLen > maxProbeBytes {
		tailLen = maxProbeBytes
	}
	tail, err := archiveutil.ReadSlice(r, size, size-tailLen, tailLen)
	if err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Contains(tail, []byte("=yend ")) {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, data, err := decodeYEnc(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           hdr.name,
		Size:           int64(len(data)),
		CompressedSize: size,
		Method:         "yEnc",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, data, err := decodeYEnc(r, size)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           hdr.name,
		Size:           int64(len(data)),
		CompressedSize: size,
		Method:         "yEnc",
	}, bytes.NewReader(data))
}

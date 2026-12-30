// Package oberon implements extraction for ETH Oberon AsciiCoder archives
// (AsciiCoder.DecodeFiles [%] <file1> ... ~ and AsciiCoder.DecodeText [%]),
// including the optional % hash-predictor compression layer.
package oberon

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	baseChar      = 48 // '0'
	maxChar       = 48 + 63
	stopBase      = 35 // '#' (0), '$' (1), '%' (2)
	maxProbeBytes = 16 << 10
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for ETH Oberon AsciiCoder archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "oberon" }
func (f *Format) Name() string         { return "ETH Oberon AsciiCoder" }
func (f *Format) Extensions() []string { return []string{"cod", "obn"} }
func (f *Format) Headerless() bool     { return false }

type headerInfo struct {
	compressed bool
	names      []string
	bodyOffset int64
}

func parseHeader(buf []byte, origName string) (*headerInfo, error) {
	s := string(buf)
	idx := strings.Index(s, "AsciiCoder.DecodeFiles")
	isText := false
	if idx < 0 {
		idx = strings.Index(s, "AsciiCoder.DecodeText")
		if idx < 0 {
			return nil, fmt.Errorf("oberon: missing AsciiCoder header")
		}
		isText = true
	}
	if idx > 0 && s[idx-1] != '\n' && s[idx-1] != '\r' && s[idx-1] != ' ' && s[idx-1] != '\t' {
		return nil, fmt.Errorf("oberon: header not at token boundary")
	}

	if isText {
		pos := idx + len("AsciiCoder.DecodeText")
		// Advance to end of line
		eol := strings.IndexAny(s[pos:], "\r\n")
		var rest string
		if eol < 0 {
			rest = s[pos:]
			pos = len(s)
		} else {
			rest = s[pos : pos+eol]
			pos = pos + eol + 1
		}
		compressed := strings.Contains(rest, "%")
		base := filepath.Base(origName)
		if base == "" || base == "." || base == "/" || base == `\` {
			base = "oberon.txt"
		} else {
			base = strings.TrimSuffix(base, filepath.Ext(base)) + ".txt"
		}
		name, err := archiveutil.CleanName([]byte(base))
		if err != nil || name == "" {
			name = "oberon.txt"
		}
		return &headerInfo{
			compressed: compressed,
			names:      []string{name},
			bodyOffset: int64(pos),
		}, nil
	}

	pos := idx + len("AsciiCoder.DecodeFiles")
	tildeRel := strings.IndexByte(s[pos:], '~')
	if tildeRel < 0 {
		return nil, fmt.Errorf("oberon: missing '~' terminator in DecodeFiles header")
	}
	toks := strings.Fields(s[pos : pos+tildeRel])
	compressed := false
	var names []string
	for i, tok := range toks {
		if i == 0 && tok == "%" {
			compressed = true
			continue
		}
		name, err := archiveutil.CleanName([]byte(tok))
		if err != nil || name == "" {
			return nil, fmt.Errorf("oberon: invalid filename %q", tok)
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("oberon: empty file list")
	}
	return &headerInfo{
		compressed: compressed,
		names:      names,
		bodyOffset: int64(pos + tildeRel + 1),
	}, nil
}

// expandOberon decompresses an ETH Oberon AsciiCoder '%' hash-predictor stream.
func expandOberon(src []byte) ([]byte, error) {
	pos := 0
	var outLen int64
	var shift uint
	for {
		if pos >= len(src) {
			return nil, fmt.Errorf("oberon: truncated length varint")
		}
		b := src[pos]
		pos++
		if b < 128 {
			v := int64(int8(b<<1) >> 1)
			outLen |= v << shift
			break
		}
		outLen |= int64(b&0x7f) << shift
		shift += 7
		if shift > 35 {
			return nil, fmt.Errorf("oberon: varint overflow")
		}
	}
	if outLen < 0 {
		return nil, fmt.Errorf("oberon: negative expanded length %d", outLen)
	}
	if _, err := archiveutil.CheckOutputSize(outLen, 0); err != nil {
		return nil, fmt.Errorf("oberon: %w", err)
	}

	out := make([]byte, 0, outLen)
	var table [16384]byte
	hash := 0
	bitPos := 0
	var curByte byte

	readBit := func() (int, bool) {
		if bitPos == 0 {
			if pos >= len(src) {
				return 0, false
			}
			curByte = src[pos]
			pos++
			bitPos = 8
		}
		b := int(curByte & 1)
		curByte >>= 1
		bitPos--
		return b, true
	}

	for int64(len(out)) < outLen {
		bit, ok := readBit()
		if !ok {
			return nil, fmt.Errorf("oberon: unexpected EOF expanding (%d of %d bytes)", len(out), outLen)
		}
		var outB byte
		if bit == 0 {
			outB = table[hash]
		} else {
			for k := 0; k < 8; k++ {
				bb, ok2 := readBit()
				if !ok2 {
					return nil, fmt.Errorf("oberon: unexpected EOF reading literal byte")
				}
				outB |= byte(bb) << uint(k)
			}
			table[hash] = outB
		}
		out = append(out, outB)
		hash = (16*hash + int(outB)) & 0x3fff
	}
	return out, nil
}

type decodedFile struct {
	name string
	data []byte
}

func decodeArchive(r io.ReaderAt, size int64, origName string) ([]decodedFile, bool, error) {
	if size <= 0 || size > archiveutil.DefaultMaxMemberBytes {
		return nil, false, fmt.Errorf("oberon: invalid archive size %d", size)
	}
	all, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return nil, false, err
	}
	hdrSlice := all
	if len(hdrSlice) > 64<<10 {
		hdrSlice = hdrSlice[:64<<10]
	}
	h, err := parseHeader(hdrSlice, origName)
	if err != nil {
		return nil, false, err
	}

	body := all[h.bodyOffset:]
	pos := 0
	var out []decodedFile

	for _, name := range h.names {
		var raw bytes.Buffer
		factor, div, rest := 1, 256, 0
		stopped := false
		var stopMod int
		for pos < len(body) {
			ch := body[pos]
			pos++
			if ch >= baseChar && ch <= maxChar {
				v := int(ch) - baseChar
				if factor == 1 {
					rest = v
					div = 4
					factor = 64
				} else {
					raw.WriteByte(byte(rest + (v%div)*factor))
					rest = v / div
					div *= 4
					factor /= 4
				}
			} else if ch >= stopBase && ch <= stopBase+2 {
				stopMod = int(ch - stopBase)
				stopped = true
				break
			} else if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
				continue
			} else {
				return nil, false, fmt.Errorf("oberon: %s: unexpected character 0x%02x", name, ch)
			}
		}
		if !stopped {
			return nil, false, fmt.Errorf("oberon: %s: missing stop marker", name)
		}
		if raw.Len()%3 != stopMod {
			return nil, false, fmt.Errorf("oberon: %s: stop check mismatch (len%%3=%d, stop=%d)", name, raw.Len()%3, stopMod)
		}
		payload := raw.Bytes()
		if h.compressed {
			payload, err = expandOberon(payload)
			if err != nil {
				return nil, false, fmt.Errorf("oberon: %s: %w", name, err)
			}
		} else {
			payload = append([]byte(nil), payload...)
		}
		out = append(out, decodedFile{name: name, data: payload})
	}
	return out, h.compressed, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 32 {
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
	h, err := parseHeader(buf, "")
	if err != nil {
		return format.ProbeResult{}
	}
	// Verify at least 4 valid AsciiCoder characters follow the header.
	rest := buf[h.bodyOffset:]
	valid := 0
	for _, ch := range rest {
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if (ch >= baseChar && ch <= maxChar) || (ch >= stopBase && ch <= stopBase+2) {
			valid++
			if valid >= 4 {
				variant := "Raw"
				if h.compressed {
					variant = "Compressed"
				}
				return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
			}
			continue
		}
		return format.ProbeResult{}
	}
	return format.ProbeResult{}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	files, compressed, err := decodeArchive(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	meth := "AsciiCoder"
	if compressed {
		meth = "AsciiCoder-Compressed"
	}
	out := make([]format.Entry, len(files))
	for i, df := range files {
		out[i] = format.Entry{
			Name:   df.name,
			Size:   int64(len(df.data)),
			Method: meth,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	files, compressed, err := decodeArchive(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	meth := "AsciiCoder"
	if compressed {
		meth = "AsciiCoder-Compressed"
	}
	for _, df := range files {
		if err := sink.WriteEntry(format.Entry{
			Name:   df.name,
			Size:   int64(len(df.data)),
			Method: meth,
		}, bytes.NewReader(df.data)); err != nil {
			return err
		}
	}
	return nil
}

package kgb

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements KGB Archiver (.kgb / .kge, PAQ6v2) extraction.
type Format struct{}

func (f *Format) ID() string           { return "kgb" }
func (f *Format) Name() string         { return "KGB Archiver (PAQ6v2)" }
func (f *Format) Extensions() []string { return []string{"kgb", "kge"} }
func (f *Format) Headerless() bool     { return false }

type kgbEntry struct {
	name string
	size int64
}

type kgbHeader struct {
	progName   string
	mem        int
	entries    []kgbEntry
	dataOffset int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 14 {
		return format.ProbeResult{}
	}
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("level-%d", hdr.mem),
	}
}

// readHeaderLine mirrors KGB_archiver/posix.cc getline(): reads until the first
// control byte (< 32) except '\t', and consumes a trailing '\n' after '\r'.
func readHeaderLine(br *bufio.Reader, consumed *int64) (string, error) {
	var buf bytes.Buffer
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf.String(), io.EOF
			}
			return "", err
		}
		*consumed++
		if b < 32 && b != '\t' {
			if b == '\r' {
				if _, err := br.ReadByte(); err == nil {
					*consumed++
				}
			}
			return buf.String(), nil
		}
		if buf.Len() > 4096 {
			return "", errors.New("kgb: header line too long")
		}
		buf.WriteByte(b)
	}
}

func parseHeader(r io.ReaderAt, size int64) (*kgbHeader, error) {
	if size < 14 {
		return nil, fmt.Errorf("kgb: archive too small (%d bytes)", size)
	}

	// Cap header inspection to 1 MiB to protect Probe against malformed huge files.
	maxHdr := size
	if maxHdr > 1<<20 {
		maxHdr = 1 << 20
	}
	sr := io.NewSectionReader(r, 0, maxHdr)
	br := bufio.NewReader(sr)
	var consumed int64

	line1, err := readHeaderLine(br, &consumed)
	if err != nil {
		return nil, fmt.Errorf("kgb: read header signature: %w", err)
	}

	var progName string
	switch {
	case strings.HasPrefix(line1, "KGB_arch"):
		progName = "KGB_arch"
	case strings.HasPrefix(line1, "PAQ6"):
		progName = "PAQ6"
	default:
		return nil, fmt.Errorf("kgb: invalid signature line %q", line1)
	}

	mem := 3
	if len(line1) > 2 && line1[len(line1)-2] == '-' {
		c := line1[len(line1)-1]
		if c >= '0' && c <= '9' {
			mem = int(c - '0')
		} else {
			return nil, fmt.Errorf("kgb: invalid compression level %q", c)
		}
	}

	var entries []kgbEntry
	for {
		line, err := readHeaderLine(br, &consumed)
		if err != nil {
			return nil, fmt.Errorf("kgb: unexpected EOF in file header")
		}
		if len(line) <= 1 {
			break
		}
		tabIdx := strings.IndexByte(line, '\t')
		if tabIdx <= 0 || tabIdx == len(line)-1 {
			return nil, fmt.Errorf("kgb: malformed file entry line %q", line)
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(line[:tabIdx]), 10, 64)
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("kgb: invalid file size in %q", line)
		}
		entries = append(entries, kgbEntry{
			name: line[tabIdx+1:],
			size: sz,
		})
	}

	if len(entries) == 0 {
		return nil, errors.New("kgb: archive contains no file entries")
	}

	// Verify end-of-header marker "\f\0" (0x0c, 0x00).
	c1, err := br.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("kgb: missing header terminator: %w", err)
	}
	c2, err := br.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("kgb: missing header terminator: %w", err)
	}
	consumed += 2
	if c1 != '\f' || c2 != 0 {
		return nil, fmt.Errorf("kgb: invalid header terminator 0x%02x 0x%02x", c1, c2)
	}

	return &kgbHeader{
		progName:   progName,
		mem:        mem,
		entries:    entries,
		dataOffset: consumed,
	}, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	method := fmt.Sprintf("PAQ6v2 (-%d)", hdr.mem)
	out := make([]format.Entry, len(hdr.entries))
	for i, e := range hdr.entries {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: -1, // solid stream
			Method:         method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}

	sr := io.NewSectionReader(r, hdr.dataOffset, size-hdr.dataOffset)
	dec := newPAQ6Decoder(hdr.mem, sr)
	method := fmt.Sprintf("PAQ6v2 (-%d)", hdr.mem)

	for _, e := range hdr.entries {
		entry := format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: -1,
			Method:         method,
		}
		lr := io.LimitReader(dec, e.size)
		if err := sink.WriteEntry(entry, lr); err != nil {
			return err
		}
	}
	return nil
}

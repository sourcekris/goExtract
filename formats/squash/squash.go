// Package squash implements extraction for Acorn RISC OS Squash ("SQSH")
// single-file LZW archives (20-byte header + Unix compress 1F 9D stream).
package squash

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic     = "SQSH"
	headerLen = 20
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Acorn RISC OS Squash archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "squash" }
func (f *Format) Name() string         { return "Acorn RISC OS Squash" }
func (f *Format) Extensions() []string { return []string{"sqsh", "squash"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	origLen int64
	modTime time.Time
	lzwCfg  lzwstd.Config
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerLen+4 {
		return nil, fmt.Errorf("squash: file too short")
	}
	var raw [headerLen + 3]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return nil, err
	}
	if string(raw[0:4]) != magic {
		return nil, fmt.Errorf("squash: invalid magic")
	}
	origLen := int64(binary.LittleEndian.Uint32(raw[4:8]))
	loadAddr := binary.LittleEndian.Uint32(raw[8:12])
	execAddr := binary.LittleEndian.Uint32(raw[12:16])

	// Offset 20 starts a standard Unix compress (.Z) 3-byte header (1F 9D <flags>).
	if raw[20] != 0x1f || raw[21] != 0x9d {
		return nil, fmt.Errorf("squash: missing embedded 1F 9D LZW stream")
	}
	flags := raw[22]
	if (flags & 0x60) != 0 {
		return nil, fmt.Errorf("squash: invalid LZW flags 0x%02x", flags)
	}
	maxBits := int(flags & 0x1f)
	if maxBits < 9 || maxBits > 16 {
		return nil, fmt.Errorf("squash: invalid LZW maxBits %d", maxBits)
	}
	cfg := lzwstd.UnixCompressConfig(maxBits, origLen)
	if (flags & 0x80) == 0 {
		cfg.ClearCode = -1
		cfg.FirstDynCode = 256
	}

	var modTime time.Time
	// RISC OS stamped files have top 12 bits of loadAddr == 0xFFF.
	if (loadAddr & 0xfff00000) == 0xfff00000 {
		cs := (uint64(loadAddr&0xff) << 32) | uint64(execAddr)
		// RISC OS epoch: 1900-01-01 00:00:00 UTC (2208988800s before Unix epoch).
		const riscEpochOffset = 2208988800
		secs := cs / 100
		if secs > riscEpochOffset {
			modTime = time.Unix(int64(secs-riscEpochOffset), int64((cs%100)*10_000_000)).UTC()
		}
	}

	return &header{
		origLen: origLen,
		modTime: modTime,
		lzwCfg:  cfg,
	}, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".sqsh", ".squash"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("LZW-%d", h.lzwCfg.MaxBits),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.origLen,
		CompressedSize: size - headerLen,
		ModTime:        h.modTime,
		Method:         fmt.Sprintf("Squash-LZW%d", h.lzwCfg.MaxBits),
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if _, err := archiveutil.CheckOutputSize(h.origLen, 0); err != nil {
		return fmt.Errorf("squash: %w", err)
	}
	var out bytes.Buffer
	if h.origLen > 0 {
		out.Grow(int(h.origLen))
	}
	sr := io.NewSectionReader(r, headerLen+3, size-(headerLen+3))
	if err := lzwstd.Decode(sr, &out, h.lzwCfg); err != nil {
		return fmt.Errorf("squash: lzw decode: %w", err)
	}
	got := int64(out.Len())
	if got != h.origLen {
		// Early Acorn RISC OS Squash encoders occasionally omitted the final
		// partial (<8-code) 12-bit LZW output buffer at EOF, leaving the
		// otherwise valid LZW stream 1..32 bytes short of the header length.
		if !(h.origLen > 0 && got > 0 && h.origLen-got <= 32) {
			return fmt.Errorf("squash: size mismatch (got %d, want %d)", got, h.origLen)
		}
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           got,
		CompressedSize: size - headerLen,
		ModTime:        h.modTime,
		Method:         fmt.Sprintf("Squash-LZW%d", h.lzwCfg.MaxBits),
	}, bytes.NewReader(out.Bytes()))
}

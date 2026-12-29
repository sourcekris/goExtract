package compress

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native Unix compress (.Z) and compound .tar.Z / .taz
// extraction using pkg/codec/lzwstd and archive/tar.
type Format struct{}

func (f *Format) ID() string           { return "compress" }
func (f *Format) Name() string         { return "Unix compress (.Z)" }
func (f *Format) Extensions() []string { return []string{"z", "taz"} }
func (f *Format) Headerless() bool     { return false }

func parseHeader(r io.ReaderAt, size int64) (lzwstd.Config, bool) {
	if size < 4 {
		return lzwstd.Config{}, false
	}
	var hdr [3]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return lzwstd.Config{}, false
	}
	if hdr[0] != 0x1f || hdr[1] != 0x9d {
		return lzwstd.Config{}, false
	}
	// Reserved bits 5..6 must be zero in valid Unix compress headers.
	if (hdr[2] & 0x60) != 0 {
		return lzwstd.Config{}, false
	}
	maxBits := int(hdr[2] & 0x1f)
	if maxBits < 9 || maxBits > 16 {
		return lzwstd.Config{}, false
	}
	blockMode := (hdr[2] & 0x80) != 0
	cfg := lzwstd.UnixCompressConfig(maxBits, -1)
	// Unix compress ALWAYS aligns the bitstream to 8-code groups on bit-width
	// bumps (even when block_mode bit 0x80 is clear); block_mode only controls
	// whether code 256 is CLEAR (FirstDynCode=257) vs dynamic (FirstDynCode=256).
	if !blockMode {
		cfg.ClearCode = -1
		cfg.FirstDynCode = 256
	}
	return cfg, true
}

func decodeAll(r io.ReaderAt, size int64, maxOut int64) ([]byte, error) {
	cfg, ok := parseHeader(r, size)
	if !ok {
		return nil, fmt.Errorf("compress: invalid .Z header")
	}
	if maxOut > 0 {
		cfg.ExpectedLen = maxOut
	} else {
		cfg.ExpectedLen = archiveutil.DefaultMaxMemberBytes + 1
	}
	var out bytes.Buffer
	sr := io.NewSectionReader(r, 3, size-3)
	if err := lzwstd.Decode(sr, &out, cfg); err != nil {
		return nil, fmt.Errorf("compress: lzw decode: %w", err)
	}
	if maxOut <= 0 && int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
		return nil, fmt.Errorf("compress: decompressed size exceeds safety limit (%d bytes)", archiveutil.DefaultMaxMemberBytes)
	}
	return out.Bytes(), nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	cfg, ok := parseHeader(r, size)
	if !ok {
		return format.ProbeResult{}
	}
	// Decode up to 512 bytes to verify LZW validity and detect .tar.Z.
	cfg.ExpectedLen = 512
	var peek bytes.Buffer
	if err := lzwstd.Decode(io.NewSectionReader(r, 3, size-3), &peek, cfg); err != nil {
		return format.ProbeResult{}
	}
	variant := fmt.Sprintf("LZW-%d", cfg.MaxBits)
	if peek.Len() >= 512 {
		if _, isTar := tarfmt.IsTarHeader(peek.Bytes()); isTar {
			variant = "tar.Z"
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func derivedOutputName(origName string) string {
	if origName != "" {
		low := strings.ToLower(origName)
		if strings.HasSuffix(low, ".z") && len(origName) > 2 {
			return origName[:len(origName)-2]
		}
		return origName + ".out"
	}
	return "output"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	raw, err := decodeAll(r, size, 0)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 512 {
		if _, ok := tarfmt.IsTarHeader(raw); ok {
			return tarfmt.ListStream(bytes.NewReader(raw))
		}
	}
	return []format.Entry{{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "LZW (compress)",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	raw, err := decodeAll(r, size, 0)
	if err != nil {
		return err
	}
	if len(raw) >= 512 {
		if _, ok := tarfmt.IsTarHeader(raw); ok {
			return tarfmt.ExtractStream(bytes.NewReader(raw), sink)
		}
	}
	entry := format.Entry{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "LZW (compress)",
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}

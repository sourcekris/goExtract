package compress

import (
	"bytes"
	"compress/flate"
	"fmt"
	"io"
	"strings"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native Unix compress (.Z, 1F 9D), SCO compress LZH (1F A0),
// and 4.3BSD-Quasijarus strong compress (1F A1), including single-step compound
// .tar.Z / .taz extraction.
type Format struct{}

func (f *Format) ID() string           { return "compress" }
func (f *Format) Name() string         { return "Unix compress (.Z)" }
func (f *Format) Extensions() []string { return []string{"z", "taz"} }
func (f *Format) Headerless() bool     { return false }

const (
	modeLZW        = 1 // 1F 9D
	modeSCOLZH     = 2 // 1F A0 (SCO Unix compress -H: raw LH5 stopping on 0-code block)
	modeQuasijarus = 3 // 1F A1 (4.3BSD-Quasijarus strong compress: raw DEFLATE)
)

type headerInfo struct {
	mode   int
	lzwCfg lzwstd.Config
}

func parseHeader(r io.ReaderAt, size int64) (headerInfo, bool) {
	if size < 4 {
		return headerInfo{}, false
	}
	var hdr [3]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return headerInfo{}, false
	}
	if hdr[0] != 0x1f {
		return headerInfo{}, false
	}
	switch hdr[1] {
	case 0x9d:
		// Reserved bits 5..6 must be zero in valid Unix compress headers.
		if (hdr[2] & 0x60) != 0 {
			return headerInfo{}, false
		}
		maxBits := int(hdr[2] & 0x1f)
		if maxBits < 9 || maxBits > 16 {
			return headerInfo{}, false
		}
		blockMode := (hdr[2] & 0x80) != 0
		cfg := lzwstd.UnixCompressConfig(maxBits, -1)
		if !blockMode {
			cfg.ClearCode = -1
			cfg.FirstDynCode = 256
		}
		return headerInfo{mode: modeLZW, lzwCfg: cfg}, true
	case 0xa0:
		return headerInfo{mode: modeSCOLZH}, true
	case 0xa1:
		return headerInfo{mode: modeQuasijarus}, true
	default:
		return headerInfo{}, false
	}
}

func decodeAll(r io.ReaderAt, size int64, maxOut int64) ([]byte, headerInfo, error) {
	info, ok := parseHeader(r, size)
	if !ok {
		return nil, headerInfo{}, fmt.Errorf("compress: invalid .Z header")
	}
	limit := maxOut
	if limit <= 0 {
		limit = archiveutil.DefaultMaxMemberBytes + 1
	}

	var out bytes.Buffer
	switch info.mode {
	case modeLZW:
		cfg := info.lzwCfg
		cfg.ExpectedLen = limit
		sr := io.NewSectionReader(r, 3, size-3)
		if err := lzwstd.Decode(sr, &out, cfg); err != nil {
			return nil, info, fmt.Errorf("compress: lzw decode: %w", err)
		}
	case modeSCOLZH:
		sr := io.NewSectionReader(r, 2, size-2)
		if err := lzhuf.DecodeLH5x(sr, &out, limit, lzhuf.VariantLH5, ' ', true); err != nil {
			return nil, info, fmt.Errorf("compress: sco-lzh decode: %w", err)
		}
	case modeQuasijarus:
		sr := io.NewSectionReader(r, 2, size-2)
		fr := flate.NewReader(sr)
		defer fr.Close()
		lr := io.LimitReader(fr, limit)
		if _, err := io.Copy(&out, lr); err != nil {
			return nil, info, fmt.Errorf("compress: quasijarus deflate decode: %w", err)
		}
	}

	if maxOut <= 0 && int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
		return nil, info, fmt.Errorf("compress: decompressed size exceeds safety limit (%d bytes)", archiveutil.DefaultMaxMemberBytes)
	}
	return out.Bytes(), info, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	info, ok := parseHeader(r, size)
	if !ok {
		return format.ProbeResult{}
	}

	var peek []byte
	var variant string
	switch info.mode {
	case modeLZW:
		cfg := info.lzwCfg
		cfg.ExpectedLen = 512
		var buf bytes.Buffer
		if err := lzwstd.Decode(io.NewSectionReader(r, 3, size-3), &buf, cfg); err != nil {
			return format.ProbeResult{}
		}
		peek = buf.Bytes()
		variant = fmt.Sprintf("LZW-%d", cfg.MaxBits)
	case modeSCOLZH:
		var buf bytes.Buffer
		if err := lzhuf.DecodeLH5x(io.NewSectionReader(r, 2, size-2), &buf, 512, lzhuf.VariantLH5, ' ', true); err != nil || buf.Len() == 0 {
			return format.ProbeResult{}
		}
		peek = buf.Bytes()
		variant = "SCO-LZH"
	case modeQuasijarus:
		sr := io.NewSectionReader(r, 2, size-2)
		fr := flate.NewReader(sr)
		defer fr.Close()
		// Read up to 4 KiB to reliably reject non-DEFLATE binary files starting with 1F A1.
		buf := make([]byte, 4096)
		n, err := io.ReadFull(fr, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return format.ProbeResult{}
		}
		if n == 0 {
			return format.ProbeResult{}
		}
		peek = buf[:n]
		variant = "Quasijarus-Deflate"
	}

	if len(peek) >= 512 {
		if _, isTar := tarfmt.IsTarHeader(peek); isTar {
			variant = "tar.Z"
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func methodLabel(info headerInfo) string {
	switch info.mode {
	case modeSCOLZH:
		return "SCO-LZH (compress -H)"
	case modeQuasijarus:
		return "Quasijarus-Deflate"
	default:
		return "LZW (compress)"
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
	raw, info, err := decodeAll(r, size, 0)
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
		Method:         methodLabel(info),
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	raw, info, err := decodeAll(r, size, 0)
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
		Method:         methodLabel(info),
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}

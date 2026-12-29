package zip

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native ZIP archive extraction using Go's archive/zip
// (Store, Deflate, plus registered BZip2 method 12), including ZIP64,
// preamble-prefixed ZIPs (Python zipapps), and self-extracting ZIPs.
type Format struct{}

func (f *Format) ID() string   { return "zip" }
func (f *Format) Name() string { return "ZIP Archive" }
func (f *Format) Extensions() []string {
	return []string{"zip", "jar", "apk", "epub", "cbz", "xpi", "whl"}
}
func (f *Format) Headerless() bool { return false }

func openZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		// Handle classic BBS/XMODEM-padded ZIPs whose EOCD is followed by
		// 0x1A (CP/M/DOS EOF) or 0x00 padding bytes.
		if trimmed, ok := trimPaddedZipSize(r, size); ok {
			zr, err = zip.NewReader(io.NewSectionReader(r, 0, trimmed), trimmed)
		}
	}
	if err != nil {
		return nil, err
	}
	// Register BZip2 (ZIP method 12) using stdlib compress/bzip2.
	zr.RegisterDecompressor(12, func(rd io.Reader) io.ReadCloser {
		return io.NopCloser(bzip2.NewReader(rd))
	})
	return zr, nil
}

// trimPaddedZipSize locates a valid EOCD ("PK\x05\x06") whose trailing bytes
// are strictly XMODEM 0x1A or NUL padding when the file starts with "PK\x03\x04".
func trimPaddedZipSize(r io.ReaderAt, size int64) (int64, bool) {
	if size < 24 {
		return 0, false
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil || !bytes.Equal(head[:], []byte("PK\x03\x04")) {
		return 0, false
	}
	scanLen := int64(65536 + 4096)
	if scanLen > size {
		scanLen = size
	}
	tail := make([]byte, int(scanLen))
	base := size - scanLen
	if _, err := r.ReadAt(tail, base); err != nil {
		return 0, false
	}
	for i := len(tail) - 22; i >= 0; i-- {
		if tail[i] != 'P' || tail[i+1] != 'K' || tail[i+2] != 0x05 || tail[i+3] != 0x06 {
			continue
		}
		commentLen := int(tail[i+20]) | int(tail[i+21])<<8
		endRel := i + 22 + commentLen
		if endRel >= len(tail) {
			continue
		}
		allPad := true
		for j := endRel; j < len(tail); j++ {
			if tail[j] != 0x1a && tail[j] != 0x00 {
				allPad = false
				break
			}
		}
		if allPad {
			return base + int64(endRel), true
		}
	}
	return 0, false
}

func zipMethodName(m uint16) string {
	switch m {
	case zip.Store:
		return "Store"
	case 1:
		return "Shrink"
	case 2, 3, 4, 5:
		return fmt.Sprintf("Reduce-%d", m-1)
	case 6:
		return "Implode"
	case zip.Deflate:
		return "Deflate"
	case 12:
		return "BZip2"
	case 14:
		return "LZMA"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 22 {
		return format.ProbeResult{}
	}
	zr, err := openZip(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	var head [4]byte
	_, _ = r.ReadAt(head[:], 0)
	isPKHead := bytes.Equal(head[:], []byte("PK\x03\x04")) || bytes.Equal(head[:], []byte("PK\x05\x06")) || bytes.Equal(head[:2], []byte("PK"))
	if len(zr.File) == 0 {
		// Only accept empty ZIPs that start with PK\x05\x06 at offset 0 (prevents
		// false positives on executables embedding literal "PK\x05\x06" strings in .rdata).
		if !bytes.Equal(head[:], []byte("PK\x05\x06")) {
			return format.ProbeResult{}
		}
		return format.ProbeResult{
			Confidence: format.ConfidenceExact,
			Variant:    "ZIP (empty)",
		}
	}
	variant := "ZIP"
	if !isPKHead {
		// Verify the first entry's Local File Header actually resolves inside the stream.
		if _, err := zr.File[0].DataOffset(); err != nil {
			return format.ProbeResult{}
		}
		if (head[0] == 'M' && head[1] == 'Z') || (head[0] == 'Z' && head[1] == 'M') || (head[0] == 0x7F && head[1] == 'E') {
			variant = "ZIP SFX"
		} else {
			variant = "ZIP (preamble)"
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	zr, err := openZip(r, size)
	if err != nil {
		return nil, fmt.Errorf("zip: open: %w", err)
	}
	out := make([]format.Entry, 0, len(zr.File))
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			continue
		}
		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/")
		name := strings.TrimRight(zf.Name, "/")
		if name == "" {
			continue
		}
		out = append(out, format.Entry{
			Name:           name,
			Size:           int64(zf.UncompressedSize64),
			CompressedSize: int64(zf.CompressedSize64),
			ModTime:        zf.Modified,
			IsDir:          isDir,
			Method:         zipMethodName(zf.Method),
			CRC:            zf.CRC32,
			HasCRC:         !isDir,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	zr, err := openZip(r, size)
	if err != nil {
		return fmt.Errorf("zip: open: %w", err)
	}
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			continue
		}
		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/")
		name := strings.TrimRight(zf.Name, "/")
		if name == "" {
			continue
		}
		if isDir {
			entry := format.Entry{
				Name:    name,
				ModTime: zf.Modified,
				IsDir:   true,
				Method:  "Dir",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if (zf.Flags & 0x1) != 0 {
			return fmt.Errorf("zip: encrypted entry %q is not supported", zf.Name)
		}
		entry := format.Entry{
			Name:           name,
			Size:           int64(zf.UncompressedSize64),
			CompressedSize: int64(zf.CompressedSize64),
			ModTime:        zf.Modified,
			Method:         zipMethodName(zf.Method),
			CRC:            zf.CRC32,
			HasCRC:         true,
		}
		if zf.Method == 1 || zf.Method == 6 || zf.Method == 14 {
			rawR, err := zf.OpenRaw()
			if err != nil {
				return fmt.Errorf("zip: open raw entry %q: %w", zf.Name, err)
			}
			var plain []byte
			switch zf.Method {
			case 1:
				plain, err = decodeZipShrink(rawR, zf.UncompressedSize64)
			case 6:
				plain, err = decodeZipImplode(rawR, zf.Flags, zf.UncompressedSize64)
			case 14:
				plain, err = decodeZipLZMA(rawR, zf.Flags, zf.UncompressedSize64)
			}
			if err != nil {
				return fmt.Errorf("zip: decode entry %q (%s): %w", zf.Name, entry.Method, err)
			}
			if uint64(len(plain)) != zf.UncompressedSize64 {
				return fmt.Errorf("zip: entry %q size mismatch (got %d, want %d)", zf.Name, len(plain), zf.UncompressedSize64)
			}
			if gotCRC := crc32.ChecksumIEEE(plain); gotCRC != zf.CRC32 {
				return fmt.Errorf("zip: entry %q CRC-32 mismatch (got %08x, want %08x)", zf.Name, gotCRC, zf.CRC32)
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
				return err
			}
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("zip: open entry %q: %w", zf.Name, err)
		}
		werr := sink.WriteEntry(entry, rc)
		cerr := rc.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return fmt.Errorf("zip: verify entry %q: %w", zf.Name, cerr)
		}
	}
	return nil
}

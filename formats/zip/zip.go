package zip

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"fmt"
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
		return nil, err
	}
	// Register BZip2 (ZIP method 12) using stdlib compress/bzip2.
	zr.RegisterDecompressor(12, func(rd io.Reader) io.ReadCloser {
		return io.NopCloser(bzip2.NewReader(rd))
	})
	return zr, nil
}

func zipMethodName(m uint16) string {
	switch m {
	case zip.Store:
		return "Store"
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
		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("zip: open entry %q: %w", zf.Name, err)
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

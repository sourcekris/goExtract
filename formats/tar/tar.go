package tar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native TAR archive extraction using Go's archive/tar,
// supporting POSIX USTAR, GNU, PAX, and pre-POSIX V7 TAR archives.
type Format struct{}

func (f *Format) ID() string           { return "tar" }
func (f *Format) Name() string         { return "TAR Archive" }
func (f *Format) Extensions() []string { return []string{"tar"} }
func (f *Format) Headerless() bool     { return false }

// IsTarHeader reports whether the 512-byte block looks like a valid POSIX
// USTAR/GNU/PAX or checksum-validated pre-POSIX V7 TAR header, and returns
// its detected variant label.
func IsTarHeader(hdr []byte) (string, bool) {
	if len(hdr) < 512 {
		return "", false
	}
	blk := hdr[:512]
	if !verifyTarChecksum(blk) {
		return "", false
	}
	if bytes.Equal(blk[257:263], []byte("ustar\x00")) {
		if blk[156] == 'x' || blk[156] == 'g' {
			return "PAX", true
		}
		return "USTAR", true
	}
	if bytes.Equal(blk[257:263], []byte("ustar ")) {
		return "GNU", true
	}
	if isValidV7HeaderFields(blk) {
		return "V7", true
	}
	return "", false
}

func verifyTarChecksum(hdr []byte) bool {
	if len(hdr) < 512 {
		return false
	}
	wantSum, ok := parseOctal(hdr[148:156])
	if !ok || wantSum <= 0 {
		return false
	}
	var unsignedSum, signedSum int64
	for i := 0; i < 512; i++ {
		b := hdr[i]
		if i >= 148 && i < 156 {
			b = ' '
		}
		unsignedSum += int64(b)
		signedSum += int64(int8(b))
	}
	return wantSum == unsignedSum || wantSum == signedSum
}

func isValidV7HeaderFields(hdr []byte) bool {
	if hdr[0] < 0x20 || hdr[0] > 0x7e {
		return false
	}
	nameEnd := -1
	for i := 0; i < 100; i++ {
		if hdr[i] == 0 {
			nameEnd = i
			break
		}
		if hdr[i] < 0x20 || hdr[i] > 0x7e {
			return false
		}
	}
	if nameEnd <= 0 {
		return false
	}
	for _, rng := range [][2]int{{100, 108}, {108, 116}, {116, 124}, {124, 136}, {136, 148}} {
		if _, ok := parseOctal(hdr[rng[0]:rng[1]]); !ok {
			return false
		}
	}
	switch hdr[156] {
	case 0, '0', '1', '2', '3', '4', '5', '6', '7', 'g', 'x', 'L', 'K', 'S', 'M', 'N', 'V':
		return true
	default:
		return false
	}
}

func parseOctal(field []byte) (int64, bool) {
	s := bytes.TrimLeft(field, " \x00")
	s = bytes.TrimRight(s, " \x00")
	if len(s) == 0 {
		return 0, false
	}
	var val int64
	for _, b := range s {
		if b < '0' || b > '7' {
			return 0, false
		}
		val = (val << 3) | int64(b-'0')
	}
	return val, true
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 512 {
		return format.ProbeResult{}
	}
	var hdr [512]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	variant, ok := IsTarHeader(hdr[:])
	if !ok {
		return format.ProbeResult{}
	}
	// Verify archive/tar can actually parse the first header cleanly.
	tr := tar.NewReader(io.NewSectionReader(r, 0, size))
	if _, err := tr.Next(); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

// ListStream lists all regular file and directory entries from a TAR stream.
// Shared by raw .tar and compound compressed TAR formats (.tar.gz, .tar.bz2, .tar.Z, .tar.xz).
func ListStream(r io.Reader) ([]format.Entry, error) {
	tr := tar.NewReader(r)
	var entries []format.Entry
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: read header: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			entries = append(entries, format.Entry{
				Name:           normalizeTarName(hdr.Name),
				Size:           hdr.Size,
				CompressedSize: hdr.Size,
				ModTime:        hdr.ModTime,
				Method:         "Store",
			})
		case tar.TypeDir:
			name := normalizeTarName(hdr.Name)
			if name != "" {
				entries = append(entries, format.Entry{
					Name:    name,
					ModTime: hdr.ModTime,
					IsDir:   true,
					Method:  "Dir",
				})
			}
		default:
			// Safely skip symlinks, hardlinks, devices, FIFOs, and metadata entries.
		}
	}
	return entries, nil
}

// ExtractStream extracts all regular files and directories from a TAR stream.
// Shared by raw .tar and compound compressed TAR formats (.tar.gz, .tar.bz2, .tar.Z, .tar.xz).
func ExtractStream(r io.Reader, sink format.EntrySink) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: read header: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			entry := format.Entry{
				Name:           normalizeTarName(hdr.Name),
				Size:           hdr.Size,
				CompressedSize: hdr.Size,
				ModTime:        hdr.ModTime,
				Method:         "Store",
			}
			if err := sink.WriteEntry(entry, tr); err != nil {
				return err
			}
		case tar.TypeDir:
			name := normalizeTarName(hdr.Name)
			if name != "" {
				entry := format.Entry{
					Name:    name,
					ModTime: hdr.ModTime,
					IsDir:   true,
					Method:  "Dir",
				}
				if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
					return err
				}
			}
		default:
			// Safely skip symlinks, hardlinks, devices, FIFOs, and metadata entries.
		}
	}
	return nil
}

func normalizeTarName(name string) string {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimRight(name, "/")
	return name
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	return ListStream(io.NewSectionReader(r, 0, size))
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	return ExtractStream(io.NewSectionReader(r, 0, size), sink)
}

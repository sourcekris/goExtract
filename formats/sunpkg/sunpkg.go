// Package sunpkg implements extraction for Solaris/SunOS pkgtrans package
// datastreams ("# PaCkAgE DaTaStReAm") wrapping 512-byte-aligned CPIO streams.
package sunpkg

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/formats/cpio"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicLine = "# PaCkAgE DaTaStReAm"
	endLine   = "# end of header"
	blockSize = 512
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Solaris Package Datastream files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "sunpkg" }
func (f *Format) Name() string         { return "Solaris Package Datastream" }
func (f *Format) Extensions() []string { return []string{"pkg"} }
func (f *Format) Headerless() bool     { return false }

type pkgMember struct {
	name    string
	size    int64
	modTime time.Time
	dataOff int64
	isDir   bool
}

func alignUp512(v int64) int64 {
	rem := v % blockSize
	if rem == 0 {
		return v
	}
	return v + (blockSize - rem)
}

func isZeroBlock(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func parseHeader(r io.ReaderAt, size int64) (cpioStart int64, pkgNames []string, err error) {
	if size < blockSize+64 {
		return 0, nil, fmt.Errorf("sunpkg: file too short")
	}
	hdrRead := int64(4096)
	if size < hdrRead {
		hdrRead = size
	}
	buf := make([]byte, hdrRead)
	if _, err := r.ReadAt(buf, 0); err != nil {
		return 0, nil, err
	}
	if !bytes.HasPrefix(buf, []byte(magicLine+"\n")) && !bytes.HasPrefix(buf, []byte(magicLine+"\r\n")) {
		return 0, nil, fmt.Errorf("sunpkg: invalid magic")
	}

	idx := bytes.Index(buf, []byte("\n"+endLine))
	if idx < 0 {
		return 0, nil, fmt.Errorf("sunpkg: missing end-of-header marker")
	}
	endPos := idx + 1 + len(endLine)
	if endPos < len(buf) && buf[endPos] == '\r' {
		endPos++
	}
	if endPos < len(buf) && buf[endPos] == '\n' {
		endPos++
	}
	cpioStart = alignUp512(int64(endPos))
	if cpioStart >= size {
		return 0, nil, fmt.Errorf("sunpkg: no CPIO stream after header")
	}

	lines := strings.Split(strings.ReplaceAll(string(buf[:idx]), "\r\n", "\n"), "\n")
	for _, ln := range lines[1:] {
		fields := strings.Fields(ln)
		if len(fields) >= 3 {
			pkgNames = append(pkgNames, fields[0])
		}
	}
	return cpioStart, pkgNames, nil
}

func parseArchive(r io.ReaderAt, size int64) ([]pkgMember, string, error) {
	off, pkgNames, err := parseHeader(r, size)
	if err != nil {
		return nil, "", err
	}

	var all []pkgMember
	var firstVariant string
	seenDir := make(map[string]bool)
	seenFile := make(map[string]int)
	streamIdx := 0

	var blk [blockSize]byte
	for off < size {
		// Skip trailing/inter-stream zero padding blocks.
		rem := size - off
		check := int64(blockSize)
		if rem < check {
			check = rem
		}
		if _, err := r.ReadAt(blk[:check], off); err != nil {
			return nil, "", err
		}
		if isZeroBlock(blk[:check]) {
			off += check
			continue
		}

		sr := io.NewSectionReader(r, off, size-off)
		members, endOff, variant, err := cpio.ParseStream(sr, size-off)
		if err != nil {
			if streamIdx > 0 {
				break
			}
			return nil, "", fmt.Errorf("sunpkg: CPIO stream %d at %d: %w", streamIdx, off, err)
		}
		if firstVariant == "" {
			firstVariant = variant
		}

		// Determine package prefix when a sub-stream holds bare relative paths
		// (pkginfo/pkgmap live inside stream 0 with <pkg>/ prefix; subsequent
		// streams typically hold pkginfo/reloc/root/install without <pkg>/).
		pkgPrefix := ""
		if streamIdx > 0 && len(pkgNames) > 0 {
			pIdx := streamIdx - 1
			if pIdx >= len(pkgNames) {
				pIdx = len(pkgNames) - 1
			}
			pkgPrefix = pkgNames[pIdx]
		}

		for _, m := range members {
			rawName := strings.TrimLeft(m.Name, "/")
			// Skip Solaris extended-attribute temporary stub files emitted by pkgtrans.
			if strings.HasPrefix(rawName, "tmp/._xAtTr_") || strings.HasPrefix(rawName, "._xAtTr_") {
				continue
			}
			if pkgPrefix != "" && rawName != pkgPrefix && !strings.HasPrefix(rawName, pkgPrefix+"/") {
				rawName = pkgPrefix + "/" + rawName
			}
			clean, err := archiveutil.CleanName([]byte(rawName))
			if err != nil || clean == "" {
				continue
			}
			if m.IsDir {
				if seenDir[clean] {
					continue
				}
				seenDir[clean] = true
				all = append(all, pkgMember{
					name:    clean,
					modTime: m.ModTime,
					isDir:   true,
				})
				continue
			}
			seenFile[clean]++
			finalName := clean
			if seenFile[clean] > 1 {
				// Solaris datastreams repeat pkginfo/pkgmap in stream 0 and the
				// package payload stream; keep the first copy cleanly or skip exact duplicates.
				if strings.HasSuffix(clean, "/pkginfo") || strings.HasSuffix(clean, "/pkgmap") || clean == "pkginfo" || clean == "pkgmap" {
					continue
				}
				finalName = fmt.Sprintf("%s.%d", clean, seenFile[clean])
			}
			all = append(all, pkgMember{
				name:    finalName,
				size:    m.Size,
				modTime: m.ModTime,
				dataOff: off + m.DataOff,
			})
		}

		streamIdx++
		nextOff := alignUp512(off + endOff)
		if nextOff <= off {
			break
		}
		off = nextOff
	}

	if streamIdx == 0 || len(all) == 0 {
		return nil, "", fmt.Errorf("sunpkg: no valid CPIO entries found")
	}
	return all, firstVariant, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	cpioStart, _, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	// Verify the first CPIO stream header starts cleanly at cpioStart.
	var magic [6]byte
	if cpioStart+6 > size {
		return format.ProbeResult{}
	}
	if _, err := r.ReadAt(magic[:], cpioStart); err != nil {
		return format.ProbeResult{}
	}
	switch {
	case bytes.Equal(magic[:], []byte("070701")),
		bytes.Equal(magic[:], []byte("070702")),
		bytes.Equal(magic[:], []byte("070707")),
		magic[0] == 0xc7 && magic[1] == 0x71,
		magic[0] == 0x71 && magic[1] == 0xc7:
	default:
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "pkgtrans",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		method := "Store"
		if m.isDir {
			method = "Dir"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			ModTime:        m.modTime,
			IsDir:          m.isDir,
			Method:         method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				IsDir:   true,
				Method:  "Dir",
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		sr := io.NewSectionReader(r, m.dataOff, m.size)
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			ModTime:        m.modTime,
			Method:         "Store",
		}, sr); err != nil {
			return err
		}
	}
	return nil
}

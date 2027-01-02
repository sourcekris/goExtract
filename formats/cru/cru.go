package cru

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerLen   = 26
	dirEntryLen = 24
)

func init() {
	format.Register(&Format{})
}

// Format implements PocketWare CRUSH (.cru) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "cru" }
func (f *Format) Name() string         { return "PocketWare CRUSH (CRU)" }
func (f *Format) Extensions() []string { return []string{"cru"} }
func (f *Format) Headerless() bool     { return false }

type cruEntry struct {
	name       string
	size       int64
	dataOffset int64
	modTime    time.Time
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < headerLen {
		return format.ProbeResult{}
	}
	var hdr [14]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[0:7], []byte("CRUSH v")) || hdr[10] != 0x0a || hdr[11] != 0x1a || hdr[12] != 0x00 {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func trimNul(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func parseArchive(r io.ReaderAt, size int64) ([]cruEntry, error) {
	if size < headerLen {
		return nil, fmt.Errorf("cru: archive too small (%d bytes)", size)
	}
	var hdr [headerLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("cru: read header: %w", err)
	}
	if !bytes.Equal(hdr[0:7], []byte("CRUSH v")) || hdr[10] != 0x0a || hdr[11] != 0x1a || hdr[12] != 0x00 {
		return nil, fmt.Errorf("cru: invalid CRUSH header signature")
	}

	numPaths := int(binary.LittleEndian.Uint16(hdr[16:18]))
	numFiles := int(binary.LittleEndian.Uint16(hdr[18:20]))
	dirPos := int64(binary.LittleEndian.Uint32(hdr[22:26]))

	if dirPos < headerLen || dirPos > size {
		return nil, fmt.Errorf("cru: invalid directory offset %d", dirPos)
	}
	dirEnd := dirPos + int64(numFiles)*dirEntryLen
	if dirEnd > size {
		return nil, fmt.Errorf("cru: directory exceeds archive bounds")
	}

	// Parse optional NUL-terminated path table immediately following directory entries.
	if numPaths > 255 {
		numPaths = 255
	}
	paths := make([]string, 0, numPaths)
	if numPaths > 0 && dirEnd < size {
		tailLen := size - dirEnd
		if maxTail := int64(numPaths) * 261; tailLen > maxTail {
			tailLen = maxTail
		}
		if tail, err := archiveutil.ReadSlice(r, size, dirEnd, tailLen); err == nil {
			p := 0
			for i := 0; i < numPaths && p < len(tail); i++ {
				nul := bytes.IndexByte(tail[p:], 0)
				if nul < 0 || nul > 260 {
					break
				}
				ps := strings.ReplaceAll(string(tail[p:p+nul]), "\\", "/")
				ps = strings.Trim(ps, "/")
				paths = append(paths, ps)
				p += nul + 1
			}
		}
	}

	isIndexOnly := dirPos == headerLen
	dirRaw, err := archiveutil.ReadSlice(r, size, dirPos, int64(numFiles)*dirEntryLen)
	if err != nil {
		return nil, fmt.Errorf("cru: read directory: %w", err)
	}

	var entries []cruEntry
	dataPos := int64(headerLen)
	for i := 0; i < numFiles; i++ {
		rec := dirRaw[i*dirEntryLen : (i+1)*dirEntryLen]
		pathNum := int(rec[0])
		// rec[1] is DOS attributes; rec[2..6] is DOS time (low 16) + date (high 16).
		dosTime := binary.LittleEndian.Uint16(rec[2:4])
		dosDate := binary.LittleEndian.Uint16(rec[4:6])
		fileSize := int64(binary.LittleEndian.Uint32(rec[6:10]))
		baseName := strings.ReplaceAll(trimNul(rec[10:22]), "/", "_")
		if baseName == "" {
			baseName = "_"
		}

		fullName := baseName
		if pathNum > 0 && pathNum <= len(paths) && paths[pathNum-1] != "" {
			fullName = paths[pathNum-1] + "/" + baseName
		}

		if isIndexOnly && fileSize != 0 {
			continue
		}
		if dataPos+fileSize > dirPos {
			return nil, fmt.Errorf("cru: member %q data exceeds directory offset", fullName)
		}

		entries = append(entries, cruEntry{
			name:       fullName,
			size:       fileSize,
			dataOffset: dataPos,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
		})
		dataPos += fileSize
	}

	return entries, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.size,
			CompressedSize: it.size,
			ModTime:        it.modTime,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		sr := io.NewSectionReader(r, it.dataOffset, it.size)
		entry := format.Entry{
			Name:           it.name,
			Size:           it.size,
			CompressedSize: it.size,
			ModTime:        it.modTime,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, sr); err != nil {
			return err
		}
	}
	return nil
}

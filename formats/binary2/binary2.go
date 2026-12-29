package binary2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize   = 128
	maxChainLen  = 4096
	fileTypeDir  = 0x0F
	flagCrypted  = 0x40
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Apple II Binary II (.bny, .bqy, .bxy)
// containers (Apple II File Type Note $E0/$8000 by Gary B. Little).
type Format struct{}

func (f *Format) ID() string           { return "binary2" }
func (f *Format) Name() string         { return "Apple II Binary II" }
func (f *Format) Extensions() []string { return []string{"bny", "bqy", "bxy"} }
func (f *Format) Headerless() bool     { return false }

type bnyEntry struct {
	name       string
	isDir      bool
	encrypted  bool
	compressed bool
	modTime    time.Time
	eof        int64
	dataOffset int64
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

func parseHeaderAt(r io.ReaderAt, size, pos int64) (ent bnyEntry, filesToFollow int, nextPos int64, phantom bool, err error) {
	if pos+headerSize > size {
		return bnyEntry{}, 0, 0, false, errors.New("binary2: truncated 128-byte header")
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], pos); err != nil {
		return bnyEntry{}, 0, 0, false, err
	}
	if hdr[0] != 0x0A || hdr[1] != 0x47 || hdr[2] != 0x4C || hdr[18] != 0x02 {
		return bnyEntry{}, 0, 0, false, fmt.Errorf("binary2: invalid signature at offset %d", pos)
	}
	if hdr[19] != 0x00 {
		return bnyEntry{}, 0, 0, false, fmt.Errorf("binary2: non-zero reserved byte at offset %d", pos)
	}

	nameLen := int(hdr[23])
	if nameLen < 1 || nameLen > 64 {
		return bnyEntry{}, 0, 0, false, fmt.Errorf("binary2: invalid filename length %d", nameLen)
	}
	rawName := hdr[24 : 24+nameLen]
	if !isPrintableASCII(rawName) {
		return bnyEntry{}, 0, 0, false, errors.New("binary2: non-printable filename")
	}
	name := string(rawName)

	// Optional GS/OS Native Name at +039 when ProDOS filename is <= 15 chars.
	// Guard against space-padded ProDOS filename slots (where hdr[39] == 0x20
	// and hdr[40..72] are ASCII spaces).
	if nameLen <= 15 && hdr[24+nameLen] == 0 && hdr[39] > 0 && hdr[39] <= 48 {
		nLen := int(hdr[39])
		if isPrintableASCII(hdr[40 : 40+nLen]) {
			if cand := strings.TrimSpace(string(hdr[40 : 40+nLen])); cand != "" {
				name = cand
			}
		}
	}
	name = strings.TrimSpace(strings.TrimLeft(strings.ReplaceAll(name, ":", "/"), "/"))

	fileType := hdr[4]
	modDate := binary.LittleEndian.Uint16(hdr[10:12])
	modTime := binary.LittleEndian.Uint16(hdr[12:14])
	eof := uint32(hdr[20]) | (uint32(hdr[21]) << 8) | (uint32(hdr[22]) << 16)
	if hdr[126] >= 1 {
		eof |= uint32(hdr[116]) << 24
	}

	isDir := fileType == fileTypeDir
	phantom = hdr[124] != 0
	dataFlags := hdr[125]
	filesToFollow = int(hdr[127])

	var paddedLen int64
	if !isDir && eof > 0 {
		if _, err := archiveutil.CheckOutputSize(int64(eof), 0); err != nil {
			return bnyEntry{}, 0, 0, false, fmt.Errorf("binary2: %w", err)
		}
		paddedLen = ((int64(eof) + 127) / 128) * 128
	}

	dataOff := pos + headerSize
	// Allow slight unpadded EOF on final member while requiring full payload.
	if dataOff+int64(eof) > size {
		return bnyEntry{}, 0, 0, false, fmt.Errorf("binary2: entry %q payload out of bounds", name)
	}
	nextPos = dataOff + paddedLen
	if filesToFollow > 0 && nextPos+headerSize > size {
		return bnyEntry{}, 0, 0, false, fmt.Errorf("binary2: chained entry after %q out of bounds", name)
	}

	return bnyEntry{
		name:       name,
		isDir:      isDir,
		encrypted:  (dataFlags & flagCrypted) != 0,
		compressed: (dataFlags & 0x80) != 0,
		modTime:    archtime.FromProDOS(modDate, modTime),
		eof:        int64(eof),
		dataOffset: dataOff,
	}, filesToFollow, nextPos, phantom, nil
}

func parseArchive(r io.ReaderAt, size int64) ([]bnyEntry, error) {
	if size < headerSize {
		return nil, errors.New("binary2: file too small")
	}
	var entries []bnyEntry
	pos := int64(0)
	for count := 0; count < maxChainLen; count++ {
		ent, follow, nextPos, phantom, err := parseHeaderAt(r, size, pos)
		if err != nil {
			return nil, err
		}
		if !phantom {
			entries = append(entries, ent)
		}
		if follow == 0 {
			break
		}
		if nextPos <= pos {
			return nil, errors.New("binary2: non-advancing chain")
		}
		pos = nextPos
	}
	if len(entries) == 0 {
		return nil, errors.New("binary2: no extractable entries found")
	}
	return entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	variant := "Binary II"
	if len(entries) > 1 {
		variant = fmt.Sprintf("Binary II (%d files)", len(entries))
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	ents, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		m := "Store"
		if e.compressed {
			m = "Store (compressed payload)"
		}
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.eof,
			CompressedSize: e.eof,
			ModTime:        e.modTime,
			IsDir:          e.isDir,
			Method:         m,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	ents, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    e.name,
				IsDir:   true,
				ModTime: e.modTime,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if e.encrypted {
			return fmt.Errorf("binary2: entry %q is encrypted (not supported)", e.name)
		}
		data, err := archiveutil.ReadSlice(r, size, e.dataOffset, e.eof)
		if err != nil {
			return fmt.Errorf("binary2: entry %q: %w", e.name, err)
		}
		m := "Store"
		if e.compressed {
			m = "Store (compressed payload)"
		}
		entry := format.Entry{
			Name:           e.name,
			Size:           e.eof,
			CompressedSize: e.eof,
			ModTime:        e.modTime,
			Method:         m,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

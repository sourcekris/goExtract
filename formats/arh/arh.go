package arh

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
	arhHdrSize   = 21
	arhEntrySize = 40

	arhMethodStore = 0
	arhMethodLZSS  = 1

	lzssRingSize = 4096
	lzssRingMask = lzssRingSize - 1
	lzssInitPos  = 0x0FEE
)

// arhMagic is the 11-byte Pascal string[10] signature stored at offset 0 of
// Squash v1.21 (.arh) archives (len=10, "\x01\x09OctSqu\x09\x01").
var arhMagic = []byte{0x0A, 0x01, 0x09, 'O', 'c', 't', 'S', 'q', 'u', 0x09, 0x01}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Dominik Murk's Squash v1.21 (.arh)
// archives, supporting Store, LZSS (4 KiB zero-initialized sliding window),
// and recursive directory hierarchies.
type Format struct{}

func (f *Format) ID() string           { return "arh" }
func (f *Format) Name() string         { return "Squash ARH Archive" }
func (f *Format) Extensions() []string { return []string{"arh"} }
func (f *Format) Headerless() bool     { return false }

type arhDir struct {
	id       uint16
	parentID uint16
	name     string
	modTime  time.Time
}

type arhEntry struct {
	name       string
	isDir      bool
	method     byte
	compSize   int64
	origSize   int64
	dataOffset int64
	modTime    time.Time
}

func readPascalString(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	n := int(raw[0])
	if n > len(raw)-1 {
		return "", false
	}
	return string(raw[1 : 1+n]), true
}

func parseArchive(r io.ReaderAt, size int64) ([]arhEntry, string, error) {
	if size < arhHdrSize {
		return nil, "", fmt.Errorf("arh: file too small (%d bytes)", size)
	}
	var hdr [arhHdrSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, "", err
	}
	if !bytes.Equal(hdr[:len(arhMagic)], arhMagic) {
		return nil, "", fmt.Errorf("arh: invalid magic")
	}
	count := int(binary.LittleEndian.Uint16(hdr[19:21]))
	if count == 0 {
		return nil, "", fmt.Errorf("arh: empty entry count")
	}
	dirEnd := int64(arhHdrSize) + int64(count)*int64(arhEntrySize)
	if dirEnd > size {
		return nil, "", fmt.Errorf("arh: directory table exceeds archive size")
	}

	rawDir := make([]byte, int64(count)*int64(arhEntrySize))
	if _, err := r.ReadAt(rawDir, arhHdrSize); err != nil {
		return nil, "", err
	}

	type rawRec struct {
		isDir    bool
		dirID    uint16
		parentID uint16
		version  string
		method   byte
		compSize int64
		origSize int64
		modTime  time.Time
		baseName string
	}

	recs := make([]rawRec, count)
	dirs := make(map[uint16]arhDir)
	version := ""

	for i := 0; i < count; i++ {
		rec := rawDir[i*arhEntrySize : (i+1)*arhEntrySize]
		recType := rec[0]
		if recType > 1 {
			return nil, "", fmt.Errorf("arh: invalid entry type %d at index %d", recType, i)
		}
		dirID := binary.LittleEndian.Uint16(rec[1:3])
		parentID := binary.LittleEndian.Uint16(rec[3:5])
		verStr, ok := readPascalString(rec[5:10])
		if !ok {
			return nil, "", fmt.Errorf("arh: invalid version string at index %d", i)
		}
		method := rec[14]
		compSize := int64(binary.LittleEndian.Uint32(rec[15:19]))
		origSize := int64(binary.LittleEndian.Uint32(rec[19:23]))
		dosTime := binary.LittleEndian.Uint16(rec[23:25])
		dosDate := binary.LittleEndian.Uint16(rec[25:27])
		baseName, ok := readPascalString(rec[27:40])
		if !ok || baseName == "" {
			return nil, "", fmt.Errorf("arh: invalid entry name at index %d", i)
		}
		modTime := archtime.FromDOSParts(dosDate, dosTime)
		if recType == 1 {
			dirs[dirID] = arhDir{
				id:       dirID,
				parentID: parentID,
				name:     baseName,
				modTime:  modTime,
			}
		} else {
			if version == "" && verStr != "" && verStr != "-" {
				version = verStr
			}
		}
		recs[i] = rawRec{
			isDir:    recType == 1,
			dirID:    dirID,
			parentID: parentID,
			version:  verStr,
			method:   method,
			compSize: compSize,
			origSize: origSize,
			modTime:  modTime,
			baseName: baseName,
		}
	}

	resolveDir := func(id uint16) string {
		var parts []string
		seen := make(map[uint16]bool)
		cur := id
		for cur != 0 && !seen[cur] {
			seen[cur] = true
			d, ok := dirs[cur]
			if !ok {
				break
			}
			parts = append(parts, d.name)
			cur = d.parentID
		}
		for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
			parts[l], parts[r] = parts[r], parts[l]
		}
		return strings.Join(parts, "/")
	}

	entries := make([]arhEntry, 0, count)
	dataPos := dirEnd
	for _, rc := range recs {
		if rc.isDir {
			full := resolveDir(rc.dirID)
			if full == "" {
				full = rc.baseName
			}
			entries = append(entries, arhEntry{
				name:    full,
				isDir:   true,
				modTime: rc.modTime,
			})
			continue
		}
		if dataPos+rc.compSize > size {
			return nil, "", fmt.Errorf("arh: payload for %q exceeds archive bounds", rc.baseName)
		}
		full := rc.baseName
		if rc.dirID != 0 {
			if prefix := resolveDir(rc.dirID); prefix != "" {
				full = prefix + "/" + rc.baseName
			}
		}
		entries = append(entries, arhEntry{
			name:       full,
			isDir:      false,
			method:     rc.method,
			compSize:   rc.compSize,
			origSize:   rc.origSize,
			dataOffset: dataPos,
			modTime:    rc.modTime,
		})
		dataPos += rc.compSize
	}

	if dataPos != size {
		return nil, "", fmt.Errorf("arh: trailing data (parsed %d of %d bytes)", dataPos, size)
	}
	return entries, version, nil
}

func decompressLZSS(src []byte, origSize int64) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(origSize, 0)
	if err != nil {
		return nil, err
	}
	var ring [lzssRingSize]byte // zero-initialized per SQUASH.EXE (0128:0C4A FillChar(..., 0))
	out := make([]byte, 0, initCap)
	rpos := lzssInitPos
	inPos := 0
	var flags uint16

	for int64(len(out)) < origSize {
		flags >>= 1
		if (flags & 0xFF00) == 0 {
			if inPos >= len(src) {
				break
			}
			flags = uint16(src[inPos]) | 0xFF00
			inPos++
		}
		if (flags & 1) != 0 {
			if inPos >= len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			b := src[inPos]
			inPos++
			out = append(out, b)
			ring[rpos] = b
			rpos = (rpos + 1) & lzssRingMask
		} else {
			if inPos+1 >= len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			lo := int(src[inPos])
			hi := int(src[inPos+1])
			inPos += 2
			pos := lo | ((hi & 0xF0) << 4)
			length := (hi & 0x0F) + 3
			for k := 0; k < length && int64(len(out)) < origSize; k++ {
				b := ring[(pos+k)&lzssRingMask]
				out = append(out, b)
				ring[rpos] = b
				rpos = (rpos + 1) & lzssRingMask
			}
		}
	}

	if int64(len(out)) != origSize {
		return nil, fmt.Errorf("arh: lzss decoded %d bytes, want %d", len(out), origSize)
	}
	return out, nil
}

func methodName(m byte, isDir bool) string {
	if isDir {
		return "Dir"
	}
	switch m {
	case arhMethodStore:
		return "Store"
	case arhMethodLZSS:
		return "LZSS"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, ver, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	variant := "Squash ARH"
	if ver != "" {
		variant = "Squash " + ver
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	entries, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(entries))
	for i, e := range entries {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         methodName(e.method, e.isDir),
			IsDir:          e.isDir,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	entries, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, e := range entries {
		fe := format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         methodName(e.method, e.isDir),
			IsDir:          e.isDir,
		}
		if e.isDir {
			if err := sink.WriteEntry(fe, nil); err != nil {
				return err
			}
			continue
		}
		comp := make([]byte, e.compSize)
		if e.compSize > 0 {
			if _, err := r.ReadAt(comp, e.dataOffset); err != nil {
				return fmt.Errorf("arh: read %q: %w", e.name, err)
			}
		}
		var plain []byte
		switch {
		case e.origSize == 0:
			plain = nil
		case e.method == arhMethodStore:
			if int64(len(comp)) != e.origSize {
				return fmt.Errorf("arh: store size mismatch for %q (%d vs %d)", e.name, len(comp), e.origSize)
			}
			plain = comp
		case e.method == arhMethodLZSS:
			plain, err = decompressLZSS(comp, e.origSize)
			if err != nil {
				return fmt.Errorf("arh: decompress %q: %w", e.name, err)
			}
		default:
			return fmt.Errorf("arh: unsupported compression method %d for %q", e.method, e.name)
		}
		if err := sink.WriteEntry(fe, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}

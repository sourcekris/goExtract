package sky

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/formats/amg"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	skyArchiveMagic  = 0x40BC
	skyEntryMagic    = 0x1C94
	skyArchiveHdrSz  = 12
	skyEntryHdrSz    = 35
	skyMaxVersionBCD = 0x22

	skyFlagSplitVol  = 0x01
	skyFlagEncrypted = 0x04
	skyFlagSuperFast = 0x08
	skyFlag2Deleted  = 0x80
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for SKY v1.15 (.sky) archives, which
// use Milen Georgiev's AMG archive container and LZSS+Huffman block engine
// with archive magic 0x40BC instead of 0x36AD.
type Format struct{}

func (f *Format) ID() string           { return "sky" }
func (f *Format) Name() string         { return "SKY Archive" }
func (f *Format) Extensions() []string { return []string{"sky"} }
func (f *Format) Headerless() bool     { return false }

type skyEntry struct {
	name       string
	origSize   int64
	compSize   int64
	dataOffset int64
	modTime    time.Time
	attr       byte
	flags1     byte
	wantSum    [4]byte
}

type parsedArchive struct {
	versionBCD byte
	entries    []skyEntry
}

func parseEntryName(pathBytes, stemRaw, extRaw []byte) string {
	var stem, ext strings.Builder
	for _, b := range stemRaw {
		if b != 0 {
			stem.WriteByte(b)
		}
	}
	for _, b := range extRaw {
		if b != 0 {
			ext.WriteByte(b)
		}
	}
	base := stem.String()
	if ext.Len() > 0 {
		base += "." + ext.String()
	}
	dir := strings.Trim(strings.ReplaceAll(string(pathBytes), "\\", "/"), "/")
	if dir != "" {
		return dir + "/" + base
	}
	return base
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	if size < skyArchiveHdrSz {
		return nil, fmt.Errorf("sky: archive too small (%d bytes)", size)
	}
	var ahdr [skyArchiveHdrSz]byte
	if _, err := r.ReadAt(ahdr[:], 0); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint16(ahdr[0:2]) != skyArchiveMagic {
		return nil, fmt.Errorf("sky: invalid archive magic 0x%04x", binary.LittleEndian.Uint16(ahdr[0:2]))
	}
	ver := ahdr[2]
	if ver == 0 || ver > skyMaxVersionBCD {
		return nil, fmt.Errorf("sky: unsupported archive version 0x%02x", ver)
	}
	hdrEntries := int(binary.LittleEndian.Uint16(ahdr[4:6]))
	arcCommentLen := int64(binary.LittleEndian.Uint16(ahdr[10:12]))
	pos := int64(skyArchiveHdrSz) + arcCommentLen
	if pos > size {
		return nil, fmt.Errorf("sky: archive comment exceeds file bounds")
	}

	var entries []skyEntry
	parsedCount := 0
	var ehdr [skyEntryHdrSz]byte
	for pos < size {
		// SKY -je self-extracting archives append a 4-byte LE uint32 offset
		// trailer at EOF pointing back to the 0x40BC archive header.
		if hdrEntries > 0 && parsedCount >= hdrEntries && size-pos == 4 {
			break
		}
		if pos+skyEntryHdrSz > size {
			return nil, fmt.Errorf("sky: truncated entry header at offset %d", pos)
		}
		if _, err := r.ReadAt(ehdr[:], pos); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint16(ehdr[0:2]) != skyEntryMagic {
			return nil, fmt.Errorf("sky: invalid entry magic 0x%04x at offset %d", binary.LittleEndian.Uint16(ehdr[0:2]), pos)
		}
		totalLen := int64(binary.LittleEndian.Uint32(ehdr[2:6]))
		origSize := int64(binary.LittleEndian.Uint32(ehdr[6:10]))
		dosTime := binary.LittleEndian.Uint16(ehdr[10:12])
		dosDate := binary.LittleEndian.Uint16(ehdr[12:14])
		attr := ehdr[14]
		flags1 := ehdr[15]
		flags2 := ehdr[16]
		var wantSum [4]byte
		copy(wantSum[:], ehdr[17:21])

		pathLen := int64(ehdr[32])
		commentLen := int64(binary.LittleEndian.Uint16(ehdr[33:35]))
		metaLen := int64(skyEntryHdrSz) + pathLen + commentLen
		if totalLen < metaLen || pos+totalLen > size {
			return nil, fmt.Errorf("sky: entry length %d out of bounds at offset %d", totalLen, pos)
		}

		var pathBuf []byte
		if pathLen > 0 {
			pathBuf = make([]byte, pathLen)
			if _, err := r.ReadAt(pathBuf, pos+skyEntryHdrSz); err != nil {
				return nil, err
			}
		}

		name := parseEntryName(pathBuf, ehdr[21:29], ehdr[29:32])
		if (flags2 & skyFlag2Deleted) == 0 {
			entries = append(entries, skyEntry{
				name:       name,
				origSize:   origSize,
				compSize:   totalLen - metaLen,
				dataOffset: pos + metaLen,
				modTime:    archtime.FromDOSParts(dosDate, dosTime),
				attr:       attr,
				flags1:     flags1,
				wantSum:    wantSum,
			})
		}
		parsedCount++
		pos += totalLen
	}

	return &parsedArchive{versionBCD: ver, entries: entries}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := fmt.Sprintf("SKY %d.%d", arc.versionBCD>>4, arc.versionBCD&0x0F)
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func entryMethod(e skyEntry, r io.ReaderAt) string {
	if e.origSize == 0 {
		return "Store"
	}
	if (e.flags1 & skyFlagSuperFast) != 0 {
		return "SKY SuperFast"
	}
	if e.compSize >= 1 {
		var b [1]byte
		if _, err := r.ReadAt(b[:], e.dataOffset); err == nil && b[0] == 0 {
			return "Store"
		}
	}
	return "SKY Huffman"
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.entries))
	for i, e := range arc.entries {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         entryMethod(e, r),
			CRC:            binary.LittleEndian.Uint32(e.wantSum[:]),
			HasCRC:         true,
			IsDir:          (e.attr&0x10) != 0 && e.origSize == 0,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, e := range arc.entries {
		if (e.flags1 & skyFlagEncrypted) != 0 {
			return fmt.Errorf("sky: encrypted entry %q is not supported", e.name)
		}
		if (e.flags1 & skyFlagSplitVol) != 0 {
			return fmt.Errorf("sky: multi-volume entry %q is not supported", e.name)
		}

		fe := format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         entryMethod(e, r),
			CRC:            binary.LittleEndian.Uint32(e.wantSum[:]),
			HasCRC:         true,
			IsDir:          (e.attr&0x10) != 0 && e.origSize == 0,
		}
		if fe.IsDir {
			if err := sink.WriteEntry(fe, nil); err != nil {
				return err
			}
			continue
		}

		comp := make([]byte, e.compSize)
		if e.compSize > 0 {
			if _, err := r.ReadAt(comp, e.dataOffset); err != nil {
				return fmt.Errorf("sky: read %q: %w", e.name, err)
			}
		}

		plain, gotSum, err := amg.Decompress(comp, e.origSize, (e.flags1&skyFlagSuperFast) != 0)
		if err != nil {
			return fmt.Errorf("sky: decompress %q: %w", e.name, err)
		}
		if gotSum != e.wantSum {
			return fmt.Errorf("sky: checksum mismatch for %q (got %08x, want %08x)",
				e.name, binary.LittleEndian.Uint32(gotSum[:]), binary.LittleEndian.Uint32(e.wantSum[:]))
		}
		if err := sink.WriteEntry(fe, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}

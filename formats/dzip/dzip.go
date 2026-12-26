// Package dzip implements extraction for Dzip (.dz) archives (v2/v3).
package dzip

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	maxMajorVer   = 3
	deDiskSize    = 32
	maxDzipFiles  = 100000

	typeNormal  = 0
	typeDemV1   = 1
	typeTxt     = 2
	typePak     = 3
	typeDZ      = 4
	typeDem     = 5
	typeNehahra = 6
	typeDir     = 7
	typeStore   = 8
	typeLast    = 9
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Dzip (.dz) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "dzip" }
func (f *Format) Name() string         { return "Dzip Archive" }
func (f *Format) Extensions() []string { return []string{"dz"} }
func (f *Format) Headerless() bool     { return false }

type dirEntry struct {
	ptr   uint32
	size  uint32
	real  uint32
	len   uint16
	pak   uint16
	crc   uint32
	ftype uint32
	date  uint32
	inter uint32
	name  string
}

type archive struct {
	majVer  uint8
	minVer  uint8
	dirOff  uint32
	entries []dirEntry
}

func typeName(t uint32) string {
	switch t {
	case typeNormal:
		return "Zlib"
	case typeTxt:
		return "Zlib-Text"
	case typeDZ:
		return "Zlib-DZ"
	case typeStore:
		return "Store"
	case typeDir:
		return "Dir"
	case typePak:
		return "Quake-PAK"
	case typeDem, typeDemV1, typeNehahra:
		return "Quake-DEM"
	default:
		return fmt.Sprintf("Type(%d)", t)
	}
}

func parseDate(d uint32) time.Time {
	if d == 0 {
		return time.Time{}
	}
	adj := d + (1 << 21)
	return archtime.FromDOS(adj)
}

func parseArchive(r io.ReaderAt, size int64) (*archive, error) {
	if size < 12 {
		return nil, fmt.Errorf("dzip: file too short")
	}
	var hdr [12]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 'D' || hdr[1] != 'Z' {
		return nil, fmt.Errorf("dzip: invalid magic")
	}
	majVer := hdr[2]
	minVer := hdr[3]
	if majVer < 1 || majVer > maxMajorVer {
		return nil, fmt.Errorf("dzip: unsupported version %d.%d", majVer, minVer)
	}
	dirOff := binary.LittleEndian.Uint32(hdr[4:8])
	numFiles := binary.LittleEndian.Uint32(hdr[8:12])
	if numFiles == 0 || numFiles > maxDzipFiles || int64(dirOff) < 12 || int64(dirOff) >= size {
		return nil, fmt.Errorf("dzip: invalid directory header")
	}
	recSize := int64(deDiskSize)
	if majVer == 1 {
		recSize -= 8
	}
	if int64(numFiles)*recSize > size-int64(dirOff) {
		return nil, fmt.Errorf("dzip: directory exceeds archive size")
	}

	dirBuf, err := archiveutil.ReadSlice(r, size, int64(dirOff), size-int64(dirOff))
	if err != nil {
		return nil, fmt.Errorf("dzip: read directory: %w", err)
	}

	entries := make([]dirEntry, 0, numFiles)
	pos := 0
	for i := uint32(0); i < numFiles; i++ {
		if pos+int(recSize) > len(dirBuf) {
			return nil, fmt.Errorf("dzip: truncated directory entry %d", i)
		}
		var de dirEntry
		de.ptr = binary.LittleEndian.Uint32(dirBuf[pos : pos+4])
		de.size = binary.LittleEndian.Uint32(dirBuf[pos+4 : pos+8])
		de.real = binary.LittleEndian.Uint32(dirBuf[pos+8 : pos+12])
		de.len = binary.LittleEndian.Uint16(dirBuf[pos+12 : pos+14])
		de.pak = binary.LittleEndian.Uint16(dirBuf[pos+14 : pos+16])
		de.crc = binary.LittleEndian.Uint32(dirBuf[pos+16 : pos+20])
		de.ftype = binary.LittleEndian.Uint32(dirBuf[pos+20 : pos+24])
		if majVer >= 2 {
			de.date = binary.LittleEndian.Uint32(dirBuf[pos+24 : pos+28])
			de.inter = binary.LittleEndian.Uint32(dirBuf[pos+28 : pos+32])
		} else {
			de.inter = de.size
		}
		pos += int(recSize)

		if de.len == 0 || de.len > 257 || pos+int(de.len) > len(dirBuf) {
			return nil, fmt.Errorf("dzip: invalid name length %d in entry %d", de.len, i)
		}
		if de.ftype >= typeLast || (de.ftype == typeDemV1 && majVer > 1) {
			return nil, fmt.Errorf("dzip: invalid entry type %d", de.ftype)
		}
		name, err := archiveutil.CleanName(dirBuf[pos : pos+int(de.len)])
		if err != nil {
			return nil, fmt.Errorf("dzip: entry %d: %w", i, err)
		}
		pos += int(de.len)
		de.name = name
		entries = append(entries, de)
	}

	return &archive{
		majVer:  majVer,
		minVer:  minVer,
		dirOff:  dirOff,
		entries: entries,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("v%d.%d", arc.majVer, arc.minVer),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(arc.entries))
	for _, de := range arc.entries {
		out = append(out, format.Entry{
			Name:           de.name,
			Size:           int64(de.real),
			CompressedSize: int64(de.size),
			ModTime:        parseDate(de.date),
			IsDir:          de.ftype == typeDir,
			Method:         typeName(de.ftype),
			CRC:            de.crc,
			HasCRC:         de.ftype != typeDir && de.ftype != typePak,
		})
	}
	return out, nil
}

func decompressEntry(r io.ReaderAt, size int64, de dirEntry) ([]byte, error) {
	if _, err := archiveutil.CheckOutputSize(int64(de.real), 0); err != nil {
		return nil, fmt.Errorf("dzip: %s: %w", de.name, err)
	}
	switch de.ftype {
	case typeStore:
		data, err := archiveutil.ReadSlice(r, size, int64(de.ptr), int64(de.real))
		if err != nil {
			return nil, fmt.Errorf("dzip: %s: %w", de.name, err)
		}
		if got := archiveutil.CRC32Uninverted(data); got != de.crc {
			return nil, fmt.Errorf("dzip: %s: CRC mismatch (got 0x%08x, want 0x%08x)", de.name, got, de.crc)
		}
		return data, nil

	case typeNormal, typeTxt, typeDZ:
		comp, err := archiveutil.ReadSlice(r, size, int64(de.ptr), int64(de.size))
		if err != nil {
			return nil, fmt.Errorf("dzip: %s: %w", de.name, err)
		}
		zr, err := zlib.NewReader(bytes.NewReader(comp))
		if err != nil {
			return nil, fmt.Errorf("dzip: %s: zlib init: %w", de.name, err)
		}
		data, err := io.ReadAll(io.LimitReader(zr, int64(de.real)+1))
		_ = zr.Close()
		if err != nil {
			return nil, fmt.Errorf("dzip: %s: zlib inflate: %w", de.name, err)
		}
		if int64(len(data)) != int64(de.real) {
			return nil, fmt.Errorf("dzip: %s: size mismatch (got %d, want %d)", de.name, len(data), de.real)
		}
		if got := archiveutil.CRC32Uninverted(data); got != de.crc {
			return nil, fmt.Errorf("dzip: %s: CRC mismatch (got 0x%08x, want 0x%08x)", de.name, got, de.crc)
		}
		return data, nil

	case typeDem, typeDemV1, typeNehahra:
		return nil, fmt.Errorf("dzip: %s: Quake demo delta compression (type %d) is not supported", de.name, de.ftype)

	default:
		return nil, fmt.Errorf("dzip: %s: unsupported entry type %d", de.name, de.ftype)
	}
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	if arc.majVer == 1 {
		return fmt.Errorf("dzip: version 1 archives are not supported")
	}

	for i := 0; i < len(arc.entries); i++ {
		de := arc.entries[i]
		if de.ftype == typeDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    de.name,
				ModTime: parseDate(de.date),
				IsDir:   true,
				Method:  "Dir",
			}, nil); err != nil {
				return err
			}
			continue
		}
		if de.ftype == typePak {
			count := int(de.pak)
			if i+count >= len(arc.entries) {
				return fmt.Errorf("dzip: %s: truncated PAK member list", de.name)
			}
			var pakBody bytes.Buffer
			var pakDir bytes.Buffer
			var hdr [12]byte
			copy(hdr[0:4], "PACK")
			binary.LittleEndian.PutUint32(hdr[4:8], de.real-uint32(count*64))
			binary.LittleEndian.PutUint32(hdr[8:12], uint32(count*64))
			pakBody.Write(hdr[:])
			curOff := uint32(12)
			for k := 1; k <= count; k++ {
				child := arc.entries[i+k]
				data, err := decompressEntry(r, size, child)
				if err != nil {
					return err
				}
				pakBody.Write(data)
				var pe [64]byte
				copy(pe[0:56], child.name)
				binary.LittleEndian.PutUint32(pe[56:60], curOff)
				binary.LittleEndian.PutUint32(pe[60:64], uint32(len(data)))
				pakDir.Write(pe[:])
				curOff += uint32(len(data))
			}
			pakBody.Write(pakDir.Bytes())
			i += count
			if err := sink.WriteEntry(format.Entry{
				Name:           de.name,
				Size:           int64(pakBody.Len()),
				CompressedSize: int64(de.size),
				ModTime:        parseDate(de.date),
				Method:         "Quake-PAK",
			}, bytes.NewReader(pakBody.Bytes())); err != nil {
				return err
			}
			continue
		}

		data, err := decompressEntry(r, size, de)
		if err != nil {
			return err
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           de.name,
			Size:           int64(len(data)),
			CompressedSize: int64(de.size),
			ModTime:        parseDate(de.date),
			Method:         typeName(de.ftype),
			CRC:            de.crc,
			HasCRC:         true,
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

package esp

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
	espHeaderSize = 10
	espDirRecSize = 28

	espFlagMethodMask = 0x07
	espFlagMultimedia = 0x08
	espFlagEncrypted  = 0x40
	espFlagNotFirst   = 0x80

	espMethodStore = 4
)

var espMagic = [4]byte{'E', 'S', 'P', '>'}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for GyikSoft & MikroLab's Extension Sort
// Packer (ESP) v1.5–v1.92 (.esp) solid archives, supporting methods 0..3
// (32 KiB LZSS + dual canonical Huffman), method 4 (Store), prefix
// deduplication (REP), subdirectories, and /MM & /MM2 multimedia filters.
type Format struct{}

func (f *Format) ID() string           { return "esp" }
func (f *Format) Name() string         { return "Extension Sort Packer Archive (ESP)" }
func (f *Format) Extensions() []string { return []string{"esp"} }
func (f *Format) Headerless() bool     { return false }

type espHeader struct {
	version byte
	flags   byte
	method  byte
	dirOff  int64
}

func (h espHeader) isEncrypted() bool  { return (h.flags & espFlagEncrypted) != 0 }
func (h espHeader) isMultimedia() bool { return (h.flags & espFlagMultimedia) != 0 }
func (h espHeader) isMM2() bool        { return h.version == 0x19 }
func (h espHeader) isMultiVol() bool {
	return (h.flags&espFlagNotFirst) != 0 || h.dirOff == 0xFFFFFFFF
}
func (h espHeader) useDefaultXOR() bool { return h.version >= 0x16 }

func (h espHeader) methodName() string {
	var base string
	if h.method == espMethodStore {
		base = "Store (M4)"
	} else {
		base = fmt.Sprintf("ESP-M%d", h.method)
	}
	if h.isMM2() {
		return base + "+MM2"
	}
	if h.isMultimedia() {
		return base + "+MM"
	}
	return base
}

type espEntry struct {
	name      string
	origSize  uint32
	repLen    uint32
	storedLen uint32
	solidOff  int64
	modTime   time.Time
	attr      byte
	isDir     bool
}

func parseHeader(r io.ReaderAt, size int64) (espHeader, error) {
	var h espHeader
	if size < espHeaderSize {
		return h, fmt.Errorf("esp: archive too small (%d bytes)", size)
	}
	var raw [espHeaderSize]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return h, err
	}
	if !bytes.Equal(raw[:4], espMagic[:]) {
		return h, fmt.Errorf("esp: invalid magic")
	}
	h.version = raw[4]
	if h.version > 0x19 {
		return h, fmt.Errorf("esp: unsupported version 0x%02X", h.version)
	}
	h.flags = raw[5]
	h.method = h.flags & espFlagMethodMask
	if h.method > espMethodStore {
		return h, fmt.Errorf("esp: unknown compression method %d", h.method)
	}
	if h.version == 0x19 && !h.isMultimedia() {
		return h, fmt.Errorf("esp: invalid v1.9 header without multimedia flag")
	}
	h.dirOff = int64(binary.LittleEndian.Uint32(raw[6:10]))
	if !h.isMultiVol() && (h.dirOff < espHeaderSize || h.dirOff >= size) {
		return h, fmt.Errorf("esp: invalid directory offset %d (archive size %d)", h.dirOff, size)
	}
	return h, nil
}

func readCString(pool []byte, off int) (string, error) {
	if off < 0 || off >= len(pool) {
		return "", fmt.Errorf("esp: directory pool offset %d out of range (%d)", off, len(pool))
	}
	end := bytes.IndexByte(pool[off:], 0)
	if end < 0 {
		return "", fmt.Errorf("esp: unterminated directory name at offset %d", off)
	}
	return string(pool[off : off+end]), nil
}

func parseDirectory(dirBytes []byte, version byte) ([]espEntry, int64, error) {
	if len(dirBytes) == 0 || len(dirBytes)%espDirRecSize != 0 {
		return nil, 0, fmt.Errorf("esp: invalid directory size %d (must be non-empty multiple of %d)", len(dirBytes), espDirRecSize)
	}

	var dirPool []byte
	var entries []espEntry
	var solidOff int64

	for off := 0; off < len(dirBytes); off += espDirRecSize {
		rec := dirBytes[off : off+espDirRecSize]
		repLen := binary.LittleEndian.Uint32(rec[0:4])
		if version < 0x13 {
			repLen = 0
		}
		parentOff := binary.LittleEndian.Uint16(rec[4:6])

		nul := bytes.IndexByte(rec[6:19], 0)
		if nul <= 0 {
			return nil, 0, fmt.Errorf("esp: empty or invalid filename in directory record %d", off/espDirRecSize)
		}
		baseName := string(rec[6 : 6+nul])
		attr := rec[19]
		dosTime := binary.LittleEndian.Uint16(rec[20:22])
		dosDate := binary.LittleEndian.Uint16(rec[22:24])
		origSize := binary.LittleEndian.Uint32(rec[24:28])
		modTime := archtime.FromDOSParts(dosDate, dosTime)

		var dosPath string
		if parentOff != 0xFFFF {
			parent, err := readCString(dirPool, int(parentOff))
			if err != nil {
				return nil, 0, err
			}
			dosPath = parent + `\` + baseName
		} else {
			dosPath = baseName
		}

		isDir := (attr & 0x10) != 0
		if isDir {
			dirPool = append(dirPool, dosPath...)
			dirPool = append(dirPool, 0)
			entries = append(entries, espEntry{
				name:    strings.ReplaceAll(dosPath, `\`, "/"),
				modTime: modTime,
				attr:    attr,
				isDir:   true,
			})
			solidOff += int64(origSize)
			continue
		}

		if repLen > origSize {
			return nil, 0, fmt.Errorf("esp: invalid REP length %d > file size %d for %q", repLen, origSize, dosPath)
		}
		storedLen := origSize - repLen
		entries = append(entries, espEntry{
			name:      strings.ReplaceAll(dosPath, `\`, "/"),
			origSize:  origSize,
			repLen:    repLen,
			storedLen: storedLen,
			solidOff:  solidOff,
			modTime:   modTime,
			attr:      attr,
		})
		solidOff += int64(storedLen)
	}

	return entries, solidOff, nil
}

func decodeDirectory(r io.ReaderAt, size int64, hdr espHeader) ([]espEntry, int64, error) {
	if hdr.isMultiVol() {
		return nil, 0, fmt.Errorf("esp: multi-volume archives are not supported")
	}
	if hdr.isEncrypted() {
		return nil, 0, fmt.Errorf("esp: archive is password-encrypted")
	}
	dirCompLen := size - hdr.dirOff
	dirComp := make([]byte, dirCompLen)
	if _, err := r.ReadAt(dirComp, hdr.dirOff); err != nil {
		return nil, 0, fmt.Errorf("esp: read directory block: %w", err)
	}
	dirPlain, err := decodeESPStream(dirComp, defaultXORKey, hdr.useDefaultXOR())
	if err != nil {
		return nil, 0, fmt.Errorf("esp: decompress directory block: %w", err)
	}
	return parseDirectory(dirPlain, hdr.version)
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	variant := fmt.Sprintf("ESP v%d.%d (%s)", hdr.version>>4, hdr.version&0x0F, hdr.methodName())
	if hdr.isEncrypted() {
		variant += ", encrypted"
	} else if hdr.isMultiVol() {
		variant += ", multi-volume"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	items, _, err := decodeDirectory(r, size, hdr)
	if err != nil {
		return nil, err
	}
	mtd := hdr.methodName()
	out := make([]format.Entry, 0, len(items))
	for _, it := range items {
		compSz := int64(-1)
		if hdr.method == espMethodStore && !it.isDir {
			compSz = int64(it.storedLen)
		}
		out = append(out, format.Entry{
			Name:           it.name,
			Size:           int64(it.origSize),
			CompressedSize: compSz,
			ModTime:        it.modTime,
			Method:         mtd,
			IsDir:          it.isDir,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	items, totalSolid, err := decodeDirectory(r, size, hdr)
	if err != nil {
		return err
	}

	dataLen := hdr.dirOff - espHeaderSize
	var solid []byte
	if hdr.method == espMethodStore {
		if dataLen < totalSolid {
			return fmt.Errorf("esp: stored data truncated (%d < %d)", dataLen, totalSolid)
		}
		solid = make([]byte, dataLen)
		if dataLen > 0 {
			if _, err := r.ReadAt(solid, espHeaderSize); err != nil {
				return fmt.Errorf("esp: read stored data: %w", err)
			}
		}
	} else {
		comp := make([]byte, dataLen)
		if dataLen > 0 {
			if _, err := r.ReadAt(comp, espHeaderSize); err != nil {
				return fmt.Errorf("esp: read compressed data: %w", err)
			}
		}
		solid, err = decodeESPStream(comp, defaultXORKey, hdr.useDefaultXOR())
		if err != nil {
			return fmt.Errorf("esp: decompress solid stream: %w", err)
		}
	}

	if int64(len(solid)) < totalSolid {
		return fmt.Errorf("esp: solid stream shorter than directory total (%d < %d)", len(solid), totalSolid)
	}

	// /MM (v1.x, version != 0x19): cumulative byte delta across the solid stream.
	if hdr.isMultimedia() && !hdr.isMM2() {
		applyDelta1(solid[:totalSolid])
	}

	mtd := hdr.methodName()
	var prevFile []byte

	for _, it := range items {
		if it.isDir {
			entry := format.Entry{
				Name:    it.name,
				ModTime: it.modTime,
				Method:  mtd,
				IsDir:   true,
			}
			if err := sink.WriteEntry(entry, nil); err != nil {
				return err
			}
			continue
		}

		if uint64(it.repLen) > uint64(len(prevFile)) {
			return fmt.Errorf("esp: REP length %d exceeds previous file size %d for %q", it.repLen, len(prevFile), it.name)
		}

		rawFile, err := archiveutil.AllocOutput(int64(it.origSize))
		if err != nil {
			return fmt.Errorf("esp: %q: %w", it.name, err)
		}
		if it.repLen > 0 {
			copy(rawFile[:it.repLen], prevFile[:it.repLen])
		}
		if it.storedLen > 0 {
			copy(rawFile[it.repLen:], solid[it.solidOff:it.solidOff+int64(it.storedLen)])
		}
		prevFile = rawFile

		finalData := rawFile
		if hdr.isMM2() {
			finalData = applyMM2(rawFile)
		}

		compSz := int64(-1)
		if hdr.method == espMethodStore {
			compSz = int64(it.storedLen)
		}
		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(finalData)),
			CompressedSize: compSz,
			ModTime:        it.modTime,
			Method:         mtd,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(finalData)); err != nil {
			return err
		}
	}

	return nil
}

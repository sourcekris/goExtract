package uc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	uc2Magic      = 0x1a324355 // "UC2\x1a" LE
	uc2LengthBias = 0x01b2c3d4
	fheadSize     = 13
	xheadSize     = 16
	headerSize    = fheadSize + xheadSize

	recDirEntry    = 1
	recFileEntry   = 2
	recMasterEntry = 3
	recEndOfCdir   = 4

	tagLongName = "AIP:Win95 LongN"
)

func init() {
	format.Register(&Format{})
}

// Format implements UltraCompressor II (.uc / .uc2) archive extraction,
// supporting Ultra methods (1..9), delta-filtered methods (21..49),
// SuperMaster and per-archive Master dictionaries, directories, and Win95 long names.
type Format struct{}

func (f *Format) ID() string           { return "uc" }
func (f *Format) Name() string         { return "UltraCompressor II (UC2)" }
func (f *Format) Extensions() []string { return []string{"uc", "uc2"} }
func (f *Format) Headerless() bool     { return false }

var cp850 = [128]rune{
	0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, 0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5,
	0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9, 0x00ff, 0x00d6, 0x00dc, 0x00f8, 0x00a3, 0x00d8, 0x00d7, 0x0192,
	0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba, 0x00bf, 0x00ae, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
	0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00c1, 0x00c2, 0x00c0, 0x00a9, 0x2563, 0x2551, 0x2557, 0x255d, 0x00a2, 0x00a5, 0x2510,
	0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x00e3, 0x00c3, 0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x00a4,
	0x00f0, 0x00d0, 0x00ca, 0x00cb, 0x00c8, 0x0131, 0x00cd, 0x00ce, 0x00cf, 0x2518, 0x250c, 0x2588, 0x2584, 0x00a6, 0x00cc, 0x2580,
	0x00d3, 0x00df, 0x00d4, 0x00d2, 0x00f5, 0x00d5, 0x00b5, 0x00fe, 0x00de, 0x00da, 0x00db, 0x00d9, 0x00fd, 0x00dd, 0x00af, 0x00b4,
	0x00ad, 0x00b1, 0x2017, 0x00be, 0x00b6, 0x00a7, 0x00f7, 0x00b8, 0x00b0, 0x00a8, 0x00b7, 0x00b9, 0x00b3, 0x00b2, 0x25a0, 0x00a0,
}

var cp850Lower = [128]rune{
	0x00e7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, 0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00e4, 0x00e5,
	0x00e9, 0x00e6, 0x00e6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9, 0x00ff, 0x00f6, 0x00fc, 0x00f8, 0x00a3, 0x00f8, 0x00d7, 0x0192,
	0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00f1, 0x00aa, 0x00ba, 0x00bf, 0x00ae, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
	0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00e1, 0x00e2, 0x00e0, 0x00a9, 0x2563, 0x2551, 0x2557, 0x255d, 0x00a2, 0x00a5, 0x2510,
	0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x00e3, 0x00e3, 0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x00a4,
	0x00f0, 0x00f0, 0x00ea, 0x00eb, 0x00e8, 0x0131, 0x00ed, 0x00ee, 0x00ef, 0x2518, 0x250c, 0x2588, 0x2584, 0x00a6, 0x00ec, 0x2580,
	0x00f3, 0x00df, 0x00f4, 0x00f2, 0x00f5, 0x00f5, 0x00b5, 0x00fe, 0x00fe, 0x00fa, 0x00fb, 0x00f9, 0x00fd, 0x00fd, 0x00af, 0x00b4,
	0x00ad, 0x00b1, 0x2017, 0x00be, 0x00b6, 0x00a7, 0x00f7, 0x00b8, 0x00b0, 0x00a8, 0x00b7, 0x00b9, 0x00b3, 0x00b2, 0x25a0, 0x00a0,
}

func decodeCP850(b []byte, lower bool) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c < 128 {
			if lower && c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			sb.WriteByte(c)
		} else {
			var r rune
			if lower {
				r = cp850Lower[c-128]
			} else {
				r = cp850[c-128]
			}
			var tmp [utf8.UTFMax]byte
			n := utf8.EncodeRune(tmp[:], r)
			sb.Write(tmp[:n])
		}
	}
	return sb.String()
}

func assembleDOSName(raw [11]byte) string {
	// NUL terminates either the 8-char base or 3-char ext field (matching copy_dos_name).
	var norm [11]byte
	for i := 0; i < 8; i++ {
		if raw[i] == 0 {
			for j := i; j < 8; j++ {
				norm[j] = ' '
			}
			break
		}
		norm[i] = raw[i]
	}
	for i := 8; i < 11; i++ {
		if raw[i] == 0 {
			for j := i; j < 11; j++ {
				norm[j] = ' '
			}
			break
		}
		norm[i] = raw[i]
	}

	base := bytes.TrimRight(norm[:8], " ")
	ext := bytes.TrimRight(norm[8:11], " ")
	if len(ext) == 0 {
		return decodeCP850(base, true)
	}
	return decodeCP850(base, true) + "." + decodeCP850(ext, true)
}

type ucHeader struct {
	compLen     uint32
	cdirOffset  uint32
	cdirFletch  uint16
	verMadeBy   uint16
	verNeeded   uint16
	isPCP       bool
}

type masterEntry struct {
	id       uint32
	size     uint16
	offset   uint32
	method   uint16
	masterID uint32
	data     []byte
}

type ucEntry struct {
	parentID uint32
	dirID    uint32
	isDir    bool
	name     string
	fullPath string
	size     uint32
	csize    uint32
	offset   uint32
	method   uint16
	masterID uint32
	fletch   uint16
	modTime  time.Time
}

type parsedArchive struct {
	hdr     ucHeader
	entries []ucEntry
	masters map[uint32]*masterEntry
}

func parseHeader(r io.ReaderAt, size int64) (ucHeader, error) {
	if size < headerSize {
		return ucHeader{}, fmt.Errorf("uc: file too small (%d bytes)", size)
	}
	var buf [headerSize]byte
	if _, err := r.ReadAt(buf[:], 0); err != nil {
		return ucHeader{}, err
	}
	if binary.LittleEndian.Uint32(buf[0:4]) != uc2Magic {
		return ucHeader{}, fmt.Errorf("uc: invalid magic")
	}
	compLen := binary.LittleEndian.Uint32(buf[4:8])
	compLen2 := binary.LittleEndian.Uint32(buf[8:12])
	if compLen != compLen2-uc2LengthBias {
		return ucHeader{}, fmt.Errorf("uc: component length checksum mismatch")
	}
	totalLen := uint64(compLen) + fheadSize
	vol := binary.LittleEndian.Uint32(buf[13:17])
	if vol != 1 {
		return ucHeader{}, fmt.Errorf("uc: multi-volume archive (volume %d) not supported", vol)
	}
	cdirOff := binary.LittleEndian.Uint32(buf[17:21])
	if uint64(cdirOff) >= totalLen || int64(cdirOff)+10 > size {
		return ucHeader{}, fmt.Errorf("uc: invalid central directory offset %d", cdirOff)
	}
	verNeeded := binary.LittleEndian.Uint16(buf[26:28])
	if verNeeded > 203 {
		return ucHeader{}, fmt.Errorf("uc: unsupported version needed %d", verNeeded)
	}
	return ucHeader{
		compLen:    compLen,
		cdirOffset: cdirOff,
		cdirFletch: binary.LittleEndian.Uint16(buf[21:23]),
		verMadeBy:  binary.LittleEndian.Uint16(buf[24:26]),
		verNeeded:  verNeeded,
		isPCP:      verNeeded == 203,
	}, nil
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	if hdr.isPCP {
		return nil, fmt.Errorf("uc: PCP-compressed UC2 (v203) is not supported")
	}

	// Read COMPRESS header for central directory at hdr.cdirOffset.
	var cbuf [10]byte
	if _, err := r.ReadAt(cbuf[:], int64(hdr.cdirOffset)); err != nil {
		return nil, err
	}
	cdirMethod := binary.LittleEndian.Uint16(cbuf[4:6])
	cdirMaster := binary.LittleEndian.Uint32(cbuf[6:10])
	if cdirMaster != noMasterID {
		return nil, fmt.Errorf("uc: unexpected central directory master %d", cdirMaster)
	}

	cdirStart := int64(hdr.cdirOffset) + 10
	sr := io.NewSectionReader(r, cdirStart, size-cdirStart)
	var cdirBuf bytes.Buffer
	csum, err := decompressUltra(cdirMethod, noMasterID, nil, sr, &cdirBuf, 100_000_000)
	if err != nil {
		return nil, fmt.Errorf("uc: decompress central directory: %w", err)
	}
	if csum != hdr.cdirFletch {
		return nil, fmt.Errorf("uc: central directory checksum mismatch (expected %04X, got %04X)", hdr.cdirFletch, csum)
	}

	raw := cdirBuf.Bytes()
	pos := 0
	var entries []ucEntry
	masters := make(map[uint32]*masterEntry)
	dirMap := make(map[uint32]int) // dirID -> index into entries

	for pos < len(raw) {
		recType := raw[pos]
		pos++
		switch recType {
		case recFileEntry, recDirEntry:
			isDir := recType == recDirEntry
			need := 22 + 4
			if !isDir {
				need = 22 + 6 + 10 + 8
			}
			if pos+need > len(raw) {
				return nil, errTruncated
			}
			rec := raw[pos : pos+need]
			pos += need

			parentID := binary.LittleEndian.Uint32(rec[0:4])
			dosTime := binary.LittleEndian.Uint32(rec[5:9])
			var dosName [11]byte
			copy(dosName[:], rec[9:20])
			hasTag := rec[21] != 0

			e := ucEntry{
				parentID: parentID,
				isDir:    isDir,
				modTime:  archtime.FromDOS(dosTime),
			}
			if isDir {
				e.dirID = binary.LittleEndian.Uint32(rec[22:26])
			} else {
				e.size = binary.LittleEndian.Uint32(rec[22:26])
				e.fletch = binary.LittleEndian.Uint16(rec[26:28])
				e.csize = binary.LittleEndian.Uint32(rec[28:32])
				e.method = binary.LittleEndian.Uint16(rec[32:34])
				e.masterID = binary.LittleEndian.Uint32(rec[34:38])
				vol := binary.LittleEndian.Uint32(rec[38:42])
				if vol != 1 {
					return nil, fmt.Errorf("uc: multi-volume member (volume %d) not supported", vol)
				}
				e.offset = binary.LittleEndian.Uint32(rec[42:46])
			}

			// Consume extended metadata tags (including Win95 long filenames).
			for hasTag {
				if pos+21 > len(raw) {
					return nil, errCorrupt
				}
				tagBytes := raw[pos : pos+16]
				tagSize := int(binary.LittleEndian.Uint32(raw[pos+16 : pos+20]))
				hasTag = raw[pos+20] != 0
				pos += 21
				if tagSize < 0 || pos+tagSize > len(raw) {
					return nil, errCorrupt
				}
				payload := raw[pos : pos+tagSize]
				pos += tagSize

				tagStr := string(bytes.TrimRight(tagBytes, "\x00"))
				if tagStr == tagLongName {
					if nul := bytes.IndexByte(payload, 0); nul >= 0 {
						payload = payload[:nul]
					}
					if len(payload) > 0 {
						e.name = decodeCP850(payload, false)
					}
				}
			}

			if e.name == "" {
				e.name = assembleDOSName(dosName)
			}
			if isDir {
				dirMap[e.dirID] = len(entries)
			}
			entries = append(entries, e)

		case recMasterEntry:
			if pos+38 > len(raw) {
				return nil, errTruncated
			}
			rec := raw[pos : pos+38]
			pos += 38
			vol := binary.LittleEndian.Uint32(rec[30:34])
			if vol != 1 {
				return nil, fmt.Errorf("uc: multi-volume master (volume %d) not supported", vol)
			}
			mid := binary.LittleEndian.Uint32(rec[0:4])
			masterPref := binary.LittleEndian.Uint32(rec[26:30])
			if masterPref == 0xdededede {
				masterPref = superMasterID
			}
			masters[mid] = &masterEntry{
				id:       mid,
				size:     binary.LittleEndian.Uint16(rec[16:18]),
				offset:   binary.LittleEndian.Uint32(rec[34:38]),
				method:   binary.LittleEndian.Uint16(rec[24:26]),
				masterID: masterPref,
			}

		case recEndOfCdir:
			goto doneCdir

		default:
			return nil, fmt.Errorf("uc: unknown central directory record type %d", recType)
		}
	}
	return nil, errTruncated

doneCdir:
	// Build full normalized paths from directory hierarchy and handle duplicate file versions.
	var resolveDir func(id uint32, depth int) string
	resolveDir = func(id uint32, depth int) string {
		if id == 0 || depth > 64 {
			return ""
		}
		idx, ok := dirMap[id]
		if !ok {
			return ""
		}
		d := entries[idx]
		p := resolveDir(d.parentID, depth+1)
		if p == "" {
			return d.name
		}
		return p + "/" + d.name
	}

	for i := range entries {
		parent := resolveDir(entries[i].parentID, 0)
		if parent == "" {
			entries[i].fullPath = entries[i].name
		} else {
			entries[i].fullPath = parent + "/" + entries[i].name
		}
	}

	// UC2 stores older versions of duplicate filenames first; keep the newest with its
	// plain name and disambiguate older versions with ;<version> (matching unuc2).
	seen := make(map[string]int)
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].isDir {
			continue
		}
		p := entries[i].fullPath
		if ver := seen[p]; ver > 0 {
			entries[i].fullPath = fmt.Sprintf("%s;%d", p, ver)
		}
		seen[p]++
	}

	return &parsedArchive{
		hdr:     hdr,
		entries: entries,
		masters: masters,
	}, nil
}

func resolveMaster(r io.ReaderAt, size int64, masters map[uint32]*masterEntry, id uint32, visiting map[uint32]bool) ([]byte, error) {
	if id < firstMasterID {
		return nil, nil
	}
	m, ok := masters[id]
	if !ok {
		return nil, fmt.Errorf("uc: missing master dictionary %d", id)
	}
	if m.data != nil {
		return m.data, nil
	}
	if visiting[id] {
		return nil, fmt.Errorf("uc: circular master dictionary dependency (%d)", id)
	}
	visiting[id] = true
	defer delete(visiting, id)

	parentData, err := resolveMaster(r, size, masters, m.masterID, visiting)
	if err != nil {
		return nil, err
	}
	if int64(m.offset) >= size {
		return nil, errTruncated
	}
	capHint, err := archiveutil.CheckOutputSize(int64(m.size), 0)
	if err != nil {
		return nil, fmt.Errorf("uc: master %d: %w", id, err)
	}
	sr := io.NewSectionReader(r, int64(m.offset), size-int64(m.offset))
	var out bytes.Buffer
	out.Grow(capHint)
	if _, err := decompressUltra(m.method, m.masterID, parentData, sr, &out, uint32(m.size)); err != nil {
		return nil, fmt.Errorf("uc: decompress master %d: %w", id, err)
	}
	m.data = out.Bytes()
	return m.data, nil
}

func methodName(e ucEntry) string {
	if e.isDir {
		return "Dir"
	}
	delta, err := deltaForMethod(e.method)
	if err != nil {
		return fmt.Sprintf("Method %d", e.method)
	}
	if delta > 0 {
		return fmt.Sprintf("Ultra-M%d (Delta %d)", e.method, delta)
	}
	return fmt.Sprintf("Ultra-M%d", e.method)
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := fmt.Sprintf("v%d.%02d", hdr.verMadeBy/100, hdr.verMadeBy%100)
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.entries))
	for i, e := range arc.entries {
		out[i] = format.Entry{
			Name:           e.fullPath,
			Size:           int64(e.size),
			CompressedSize: int64(e.csize),
			ModTime:        e.modTime,
			IsDir:          e.isDir,
			Method:         methodName(e),
			CRC:            uint32(e.fletch),
			HasCRC:         !e.isDir,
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
		if e.isDir {
			entry := format.Entry{
				Name:    e.fullPath,
				ModTime: e.modTime,
				IsDir:   true,
				Method:  "Dir",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		masterData, err := resolveMaster(r, size, arc.masters, e.masterID, make(map[uint32]bool))
		if err != nil {
			return err
		}
		if int64(e.offset) > size {
			return fmt.Errorf("uc: member %q offset out of bounds", e.fullPath)
		}

		var out bytes.Buffer
		if e.size > 0 {
			capHint := int(e.size)
			if capHint > 1<<20 {
				capHint = 1 << 20
			}
			out.Grow(capHint)
		}

		sr := io.NewSectionReader(r, int64(e.offset), size-int64(e.offset))
		csum, err := decompressUltra(e.method, e.masterID, masterData, sr, &out, e.size)
		if err != nil {
			return fmt.Errorf("uc: decompress %q: %w", e.fullPath, err)
		}
		if csum != e.fletch {
			return fmt.Errorf("uc: checksum mismatch for %q (expected %04X, got %04X)", e.fullPath, e.fletch, csum)
		}
		if uint32(out.Len()) != e.size {
			return fmt.Errorf("uc: size mismatch for %q (got %d, want %d)", e.fullPath, out.Len(), e.size)
		}

		entry := format.Entry{
			Name:           e.fullPath,
			Size:           int64(out.Len()),
			CompressedSize: int64(e.csize),
			ModTime:        e.modTime,
			Method:         methodName(e),
			CRC:            uint32(e.fletch),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out.Bytes())); err != nil {
			return err
		}
	}
	return nil
}

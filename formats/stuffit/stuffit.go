package stuffit

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/formats/packit"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sitClassicHdrSize = 112
	sit5ID            = 0xA5A5A5A5
	sit5FlagDir       = 0x40
	sit5FlagCrypted   = 0x20
	maxSitEntries     = 65535
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Classic Macintosh StuffIt (.sit)
// archives (both classic v1-v4 and StuffIt 5 formats), supporting Store (0),
// RLE90 (1), 14-bit Compress LZW (2), Huffman (3), LZAH (5), Method 13
// LZ+Huffman, and Method 15 Arsenic.
type Format struct{}

func (f *Format) ID() string           { return "stuffit" }
func (f *Format) Name() string         { return "StuffIt" }
func (f *Format) Extensions() []string { return []string{"sit"} }
func (f *Format) Headerless() bool     { return false }

type sitEntry struct {
	name       string
	isDir      bool
	isRsrc     bool
	encrypted  bool
	modTime    time.Time
	method     int
	origLen    int64
	compLen    int64
	dataOffset int64
	crc16      uint16
}

func methodName(m int) string {
	switch m & 0x0F {
	case 0:
		return "Store"
	case 1:
		return "RLE90"
	case 2:
		return "Compress-14"
	case 3:
		return "Huffman"
	case 5:
		return "LZAH"
	case 6:
		return "Fixed Huffman"
	case 8:
		return "MW"
	case 13:
		return "LZ+Huffman (13)"
	case 14:
		return "Installer (14)"
	case 15:
		return "Arsenic (15)"
	default:
		return fmt.Sprintf("Method %d", m&0x0F)
	}
}

func isClassicSig(b []byte) bool {
	if len(b) < 22 {
		return false
	}
	if string(b[10:14]) != "rLau" {
		return false
	}
	if string(b[0:4]) == "SIT!" {
		return true
	}
	if b[0] == 'S' && b[1] == 'T' {
		if b[2] == 'i' && (b[3] == 'n' || (b[3] >= '0' && b[3] <= '9')) {
			return true
		}
		if b[2] >= '0' && b[2] <= '9' && b[3] >= '0' && b[3] <= '9' {
			return true
		}
	}
	return false
}

func isSit5Sig(b []byte) bool {
	const prefix = "StuffIt (c)1997-"
	const suffix = " Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n"
	if len(b) < 100 {
		return false
	}
	if string(b[:len(prefix)]) != prefix {
		return false
	}
	if string(b[len(prefix)+4:len(prefix)+4+len(suffix)]) != suffix {
		return false
	}
	return b[82] == 5
}

func sanitizeName(raw []byte) string {
	s := strings.ReplaceAll(string(bytes.TrimRight(raw, "\x00")), ":", "/")
	s = strings.TrimSpace(s)
	if s == "" {
		return "unnamed"
	}
	return s
}

func parseClassic(r io.ReaderAt, size int64) ([]sitEntry, error) {
	if size < 22 {
		return nil, errors.New("stuffit: file too small")
	}
	var arcHdr [22]byte
	if _, err := r.ReadAt(arcHdr[:], 0); err != nil {
		return nil, err
	}
	if !isClassicSig(arcHdr[:]) {
		return nil, errors.New("stuffit: invalid classic signature")
	}

	totalSize := int64(binary.BigEndian.Uint32(arcHdr[6:10]))
	limit := size
	if totalSize >= 22 && totalSize < limit {
		limit = totalSize
	}

	var entries []sitEntry
	var dirStack []string
	pos := int64(22)

	for pos+sitClassicHdrSize <= limit && len(entries) < maxSitEntries {
		var hdr [sitClassicHdrSize]byte
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		wantCRC := binary.BigEndian.Uint16(hdr[110:112])
		if gotCRC := crc16.ChecksumARC(hdr[:110]); gotCRC != wantCRC {
			return nil, fmt.Errorf("stuffit: member header CRC-16 mismatch at offset %d (expected %04X, got %04X)", pos, wantCRC, gotCRC)
		}
		pos += sitClassicHdrSize

		rsrcMethod := int(hdr[0])
		dataMethod := int(hdr[1])
		nameLen := int(hdr[2])
		if nameLen > 31 {
			nameLen = 31
		}
		name := sanitizeName(hdr[3 : 3+nameLen])
		modTime := archtime.FromMac1904(binary.BigEndian.Uint32(hdr[80:84]))
		rsrcLen := int64(binary.BigEndian.Uint32(hdr[84:88]))
		dataLen := int64(binary.BigEndian.Uint32(hdr[88:92]))
		rsrcCompLen := int64(binary.BigEndian.Uint32(hdr[92:96]))
		dataCompLen := int64(binary.BigEndian.Uint32(hdr[96:100]))
		rsrcCRC := binary.BigEndian.Uint16(hdr[100:102])
		dataCRC := binary.BigEndian.Uint16(hdr[102:104])

		const folderMask = 0x6F // ~(0x80 | 0x10)
		if (dataMethod&folderMask) == 0x20 || (rsrcMethod&folderMask) == 0x20 {
			fullPath := name
			if len(dirStack) > 0 {
				fullPath = path.Join(append(append([]string{}, dirStack...), name)...)
			}
			dirStack = append(dirStack, name)
			entries = append(entries, sitEntry{
				name:    fullPath,
				isDir:   true,
				modTime: modTime,
			})
			continue
		}
		if (dataMethod&folderMask) == 0x21 || (rsrcMethod&folderMask) == 0x21 {
			if len(dirStack) > 0 {
				dirStack = dirStack[:len(dirStack)-1]
			}
			continue
		}

		if _, err := archiveutil.CheckOutputSize(rsrcLen+dataLen, 0); err != nil {
			return nil, fmt.Errorf("stuffit: %w", err)
		}
		if pos+rsrcCompLen+dataCompLen > size {
			return nil, fmt.Errorf("stuffit: member %q payload out of bounds", name)
		}

		fullPath := name
		if len(dirStack) > 0 {
			fullPath = path.Join(append(append([]string{}, dirStack...), name)...)
		}

		if rsrcLen > 0 {
			entries = append(entries, sitEntry{
				name:       fullPath + ".rsrc",
				isRsrc:     true,
				encrypted:  (rsrcMethod & 0x80) != 0,
				modTime:    modTime,
				method:     rsrcMethod & 0x0F,
				origLen:    rsrcLen,
				compLen:    rsrcCompLen,
				dataOffset: pos,
				crc16:      rsrcCRC,
			})
		}
		if dataLen > 0 || rsrcLen == 0 {
			entries = append(entries, sitEntry{
				name:       fullPath,
				encrypted:  (dataMethod & 0x80) != 0,
				modTime:    modTime,
				method:     dataMethod & 0x0F,
				origLen:    dataLen,
				compLen:    dataCompLen,
				dataOffset: pos + rsrcCompLen,
				crc16:      dataCRC,
			})
		}
		pos += rsrcCompLen + dataCompLen
	}
	return entries, nil
}

func parseSit5(r io.ReaderAt, size int64) ([]sitEntry, error) {
	if size < 100 {
		return nil, errors.New("stuffit5: file too small")
	}
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !isSit5Sig(hdr[:]) {
		return nil, errors.New("stuffit5: invalid signature")
	}

	numEntries := int(binary.BigEndian.Uint16(hdr[92:94]))
	firstOffs := int64(binary.BigEndian.Uint32(hdr[94:98]))
	if firstOffs < 100 || firstOffs > size {
		return nil, fmt.Errorf("stuffit5: first entry offset %d out of range", firstOffs)
	}

	dirs := map[uint32]string{}
	var entries []sitEntry
	pos := firstOffs
	processed := 0

	for i := 0; i < numEntries; i++ {
		processed++
		if processed > maxSitEntries {
			return nil, errors.New("stuffit5: entry limit exceeded")
		}
		if pos+48 > size {
			return nil, fmt.Errorf("stuffit5: truncated entry header at offset %d", pos)
		}
		offs := pos

		var fixed [48]byte
		if _, err := r.ReadAt(fixed[:], offs); err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(fixed[0:4]) != sit5ID {
			return nil, fmt.Errorf("stuffit5: missing entry magic at offset %d", offs)
		}
		ver := fixed[4]
		hdrSize := int64(binary.BigEndian.Uint16(fixed[6:8]))
		if hdrSize < 48 || offs+hdrSize > size {
			return nil, fmt.Errorf("stuffit5: invalid header size %d at offset %d", hdrSize, offs)
		}
		hdrEnd := offs + hdrSize
		// Verify StuffIt 5 entry header CRC-16/ARC (bytes 32..34 zeroed).
		hdrBuf := make([]byte, int(hdrSize))
		if _, err := r.ReadAt(hdrBuf, offs); err != nil {
			return nil, err
		}
		wantHdrCRC := binary.BigEndian.Uint16(hdrBuf[32:34])
		var zeroCRC [2]byte
		gotHdrCRC := crc16.UpdateARC(crc16.UpdateARC(crc16.ChecksumARC(hdrBuf[:32]), zeroCRC[:]), hdrBuf[34:])
		if gotHdrCRC != wantHdrCRC {
			return nil, fmt.Errorf("stuffit5: entry header CRC-16 mismatch at offset %d (expected %04X, got %04X)", offs, wantHdrCRC, gotHdrCRC)
		}
		flags := fixed[9]
		modTime := archtime.FromMac1904(binary.BigEndian.Uint32(fixed[14:18]))
		dirOffs := binary.BigEndian.Uint32(fixed[26:30])
		nameLen := int64(binary.BigEndian.Uint16(fixed[30:32]))
		dataLen := int64(binary.BigEndian.Uint32(fixed[34:38]))
		dataCompLen := int64(binary.BigEndian.Uint32(fixed[38:42]))
		dataCRC := binary.BigEndian.Uint16(fixed[42:44])

		// Directory sentinel entries (datalength == 0xFFFFFFFF) appear after folders.
		if flags&sit5FlagDir != 0 && uint32(dataLen) == 0xFFFFFFFF {
			numEntries++
			pos = hdrEnd
			continue
		}

		cur := offs + 48
		var dataMethod int
		var subFiles int
		var dataEncrypted bool

		if flags&sit5FlagDir != 0 {
			subFiles = int(binary.BigEndian.Uint16(fixed[46:48]))
		} else {
			dataMethod = int(fixed[46])
			passLen := int64(fixed[47])
			if flags&sit5FlagCrypted != 0 && dataLen > 0 {
				dataEncrypted = true
				cur += passLen
			} else if passLen > 0 {
				cur += passLen
			}
		}

		if cur+nameLen > hdrEnd {
			return nil, fmt.Errorf("stuffit5: filename exceeds header at offset %d", offs)
		}
		nameBytes := make([]byte, int(nameLen))
		if nameLen > 0 {
			if _, err := r.ReadAt(nameBytes, cur); err != nil {
				return nil, err
			}
		}
		name := sanitizeName(nameBytes)
		fullPath := name
		if parent, ok := dirs[dirOffs]; ok && parent != "" {
			fullPath = path.Join(parent, name)
		}

		// Block 2 begins immediately at hdrEnd.
		b2Pos := hdrEnd
		skipExtra := int64(18)
		if ver == 1 {
			skipExtra = 22
		}
		b2FixedLen := int64(14) + skipExtra
		if b2Pos+b2FixedLen > size {
			return nil, fmt.Errorf("stuffit5: truncated block2 at offset %d", b2Pos)
		}
		var b2 [4]byte
		if _, err := r.ReadAt(b2[:], b2Pos); err != nil {
			return nil, err
		}
		something := binary.BigEndian.Uint16(b2[0:2])
		b2Pos += b2FixedLen

		hasRsrc := (something & 0x01) != 0
		var rsrcLen, rsrcCompLen int64
		var rsrcCRC uint16
		var rsrcMethod int
		var rsrcEncrypted bool
		if hasRsrc {
			if b2Pos+14 > size {
				return nil, fmt.Errorf("stuffit5: truncated resource fork header at offset %d", b2Pos)
			}
			var rh [14]byte
			if _, err := r.ReadAt(rh[:], b2Pos); err != nil {
				return nil, err
			}
			b2Pos += 14
			rsrcLen = int64(binary.BigEndian.Uint32(rh[0:4]))
			rsrcCompLen = int64(binary.BigEndian.Uint32(rh[4:8]))
			rsrcCRC = binary.BigEndian.Uint16(rh[8:10])
			rsrcMethod = int(rh[12])
			rPassLen := int64(rh[13])
			if flags&sit5FlagCrypted != 0 && rsrcLen > 0 {
				rsrcEncrypted = true
				b2Pos += rPassLen
			} else if rPassLen > 0 {
				b2Pos += rPassLen
			}
		}

		dataStart := b2Pos
		if flags&sit5FlagDir != 0 {
			dirs[uint32(offs)] = fullPath
			entries = append(entries, sitEntry{
				name:    fullPath,
				isDir:   true,
				modTime: modTime,
			})
			numEntries += subFiles
			pos = dataStart
			continue
		}

		if _, err := archiveutil.CheckOutputSize(rsrcLen+dataLen, 0); err != nil {
			return nil, fmt.Errorf("stuffit5: %w", err)
		}
		if dataStart+rsrcCompLen+dataCompLen > size {
			return nil, fmt.Errorf("stuffit5: entry %q payload out of bounds", fullPath)
		}

		if hasRsrc && rsrcLen > 0 {
			entries = append(entries, sitEntry{
				name:       fullPath + ".rsrc",
				isRsrc:     true,
				encrypted:  rsrcEncrypted,
				modTime:    modTime,
				method:     rsrcMethod & 0x0F,
				origLen:    rsrcLen,
				compLen:    rsrcCompLen,
				dataOffset: dataStart,
				crc16:      rsrcCRC,
			})
		}
		if dataLen > 0 || !hasRsrc {
			entries = append(entries, sitEntry{
				name:       fullPath,
				encrypted:  dataEncrypted,
				modTime:    modTime,
				method:     dataMethod & 0x0F,
				origLen:    dataLen,
				compLen:    dataCompLen,
				dataOffset: dataStart + rsrcCompLen,
				crc16:      dataCRC,
			})
		}

		nextPos := dataStart + rsrcCompLen + dataCompLen
		if nextPos <= offs {
			return nil, errors.New("stuffit5: non-advancing entry offset")
		}
		pos = nextPos
	}
	return entries, nil
}

func parseArchive(r io.ReaderAt, size int64) (variant string, entries []sitEntry, err error) {
	headLen := size
	if headLen > 100 {
		headLen = 100
	}
	if headLen < 22 {
		return "", nil, errors.New("stuffit: file too small")
	}
	head := make([]byte, int(headLen))
	if _, err := r.ReadAt(head, 0); err != nil {
		return "", nil, err
	}
	if isClassicSig(head) {
		ents, err := parseClassic(r, size)
		return "Classic v1-v4", ents, err
	}
	if isSit5Sig(head) {
		ents, err := parseSit5(r, size)
		return "StuffIt 5", ents, err
	}
	return "", nil, errors.New("stuffit: unrecognized signature")
}

func decompressFork(r io.ReaderAt, size int64, e sitEntry) ([]byte, error) {
	if e.encrypted {
		return nil, fmt.Errorf("stuffit: entry %q is encrypted (not supported)", e.name)
	}
	if e.origLen == 0 {
		return []byte{}, nil
	}
	if _, err := archiveutil.CheckOutputSize(e.origLen, 0); err != nil {
		return nil, fmt.Errorf("stuffit: %w", err)
	}
	sr := io.NewSectionReader(r, e.dataOffset, e.compLen)

	var out []byte
	var err error
	switch e.method {
	case 0: // Store
		out, err = archiveutil.ReadSlice(r, size, e.dataOffset, e.origLen)
	case 1: // RLE90
		out, err = archiveutil.AllocOutput(e.origLen)
		if err == nil {
			_, err = io.ReadFull(rle90.NewReader(sr), out)
		}
	case 2: // 14-bit Unix compress LZW (no 3-byte header, block mode enabled)
		var buf bytes.Buffer
		err = lzwstd.Decode(sr, &buf, lzwstd.UnixCompressConfig(14, e.origLen))
		out = buf.Bytes()
	case 3: // Static pre-order binary Huffman (shared with PackIt)
		out, err = packit.DecodeHuffman(sr, e.origLen)
	case 5: // LZAH (LHarc -lh1-)
		var buf bytes.Buffer
		err = lzhuf.DecodeLH1(sr, &buf, e.origLen)
		out = buf.Bytes()
	case 13: // StuffIt Method 13 LZ+Huffman
		out, err = decodeMethod13(sr, e.origLen)
	case 15: // Arsenic
		out, err = decodeArsenic(sr, e.origLen)
	default:
		return nil, fmt.Errorf("stuffit: unsupported compression method %d (%s) for %q", e.method, methodName(e.method), e.name)
	}
	if err != nil {
		return nil, fmt.Errorf("stuffit: decompress %q (%s): %w", e.name, methodName(e.method), err)
	}
	if int64(len(out)) != e.origLen {
		return nil, fmt.Errorf("stuffit: %q length mismatch (expected %d, got %d)", e.name, e.origLen, len(out))
	}
	// Method 15 (Arsenic) carries and verifies its own 32-bit IEEE CRC.
	if e.method != 15 {
		if got := crc16.ChecksumARC(out); got != e.crc16 {
			return nil, fmt.Errorf("stuffit: %q CRC-16 mismatch (expected %04X, got %04X)", e.name, e.crc16, got)
		}
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	variant, _, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, ents, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		m := methodName(e.method)
		if e.isRsrc {
			m += " (rsrc)"
		}
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.origLen,
			CompressedSize: e.compLen,
			ModTime:        e.modTime,
			IsDir:          e.isDir,
			Method:         m,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, ents, err := parseArchive(r, size)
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
		data, err := decompressFork(r, size, e)
		if err != nil {
			return err
		}
		m := methodName(e.method)
		if e.isRsrc {
			m += " (rsrc)"
		}
		entry := format.Entry{
			Name:           e.name,
			Size:           e.origLen,
			CompressedSize: e.compLen,
			ModTime:        e.modTime,
			Method:         m,
			CRC:            uint32(e.crc16),
			HasCRC:         e.method != 15,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

// Package hpack implements native extraction for Peter Gutmann's HPACK (.hpk)
// multi-system archiver (Level 1 format, v0.78/v0.79: Store + LZA LZSS/order-1
// adaptive arithmetic coding, subdirectories, block mode, and signed archives).
package hpack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic             = "HPAK"
	magicSize         = 4
	trailerSize       = 15 // noDirHdrs(2) + noFileHdrs(2) + dirInfoSize(4) + checksum(2) + specialInfo(1) + "HPAK"(4)
	shortTrailerSize  = 10 // noDirHdrs(2) + noFileHdrs(2) + dirInfoSize(4) + checksum(2)
	trailerCheckBytes = 8  // noDirHdrs(2) + noFileHdrs(2) + dirInfoSize(4)
	maxEOFSkip        = 1024
	maxDirBlockSize   = 64 * 1024 * 1024

	// Special info flags in archive trailer.
	specialMultipart = 0x01
	specialMultiEnd  = 0x02
	specialSecured   = 0x04
	specialEncrypted = 0x08
	specialBlock     = 0x10

	// ARCHIVEINFO bitfield (file headers).
	archOrigLen   = 0x8000
	archCoprLen   = 0x4000
	archOtherMask = 0x3000
	archOther00   = 0x0000
	archOtherBB   = 0x1000
	archOtherBW   = 0x2000
	archOtherWL   = 0x3000
	archSpecial   = 0x0800
	archExtraInfo = 0x0400
	archIsText    = 0x0200
	archStorage   = 0x01C0

	formatStored  = 0 << 6
	formatPacked  = 1 << 6
	formatUnknown = 2 << 6

	// DIRINFO bitfield (directory headers).
	dirOtherMask = 0xC0
	dirOther00   = 0x00
	dirOtherBB   = 0x40
	dirOtherBW   = 0x80
	dirOtherWL   = 0xC0
	dirSpecial   = 0x20
	dirLinked    = 0x10
	dirUnicode   = 0x08

	// EXTRAINFO bitfield.
	extraEncrypted = 0x40
	extraLinked    = 0x20
	extraUnicode   = 0x10
	extraLenMask   = 0x0F

	typeNormal    = 0
	dirTypeNormal = 0
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for HPACK (.hpk) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "hpack" }
func (f *Format) Name() string         { return "HPACK Archive" }
func (f *Format) Extensions() []string { return []string{"hpk"} }
func (f *Format) Headerless() bool     { return false }

type dirRecord struct {
	dirInfo     byte
	parentIndex uint16
	dataLen     uint32
	modTime     time.Time
	hType       uint16
	name        string
	fullPath    string
}

type fileRecord struct {
	archiveInfo uint16
	dirIndex    uint16
	auxDataLen  uint32
	modTime     time.Time
	fileLen     uint32
	dataLen     uint32
	hType       uint16
	extraInfo   byte
	dataOff     int64
	name        string
	fullPath    string
}

type parsedArchive struct {
	specialInfo byte
	blockMode   bool
	encrypted   bool
	multipart   bool
	dirs        []dirRecord
	files       []fileRecord
}

func findEndBeforePadding(r io.ReaderAt, size int64) (int64, bool) {
	if size < magicSize+trailerSize {
		return 0, false
	}
	var tail [4]byte
	if _, err := r.ReadAt(tail[:], size-4); err != nil {
		return 0, false
	}
	if string(tail[:]) == magic {
		return size, true
	}
	// HPACK allows up to 1024 bytes of trailing CP/M EOF (0x1A) Xmodem/Ymodem padding.
	if tail[3] != 0x1A {
		return 0, false
	}
	scanLen := int64(magicSize + maxEOFSkip)
	if scanLen > size {
		scanLen = size
	}
	buf, err := archiveutil.ReadSlice(r, size, size-scanLen, scanLen)
	if err != nil {
		return 0, false
	}
	end := len(buf) - 1
	for end >= magicSize && buf[end] == 0x1A {
		end--
	}
	end++
	if end >= magicSize && string(buf[end-magicSize:end]) == magic {
		return size - scanLen + int64(end), true
	}
	return 0, false
}

func readNullString(data []byte, pos int, isUnicode bool) (string, int, error) {
	if isUnicode {
		var u16 []uint16
		for {
			if pos+2 > len(data) {
				return "", pos, fmt.Errorf("hpack: truncated UTF-16 name")
			}
			w := binary.BigEndian.Uint16(data[pos : pos+2])
			pos += 2
			if w == 0 {
				break
			}
			u16 = append(u16, w)
			if len(u16) > 4096 {
				return "", pos, fmt.Errorf("hpack: name too long")
			}
		}
		return string(utf16.Decode(u16)), pos, nil
	}

	start := pos
	for pos < len(data) && data[pos] != 0 {
		pos++
		if pos-start > 4096 {
			return "", pos, fmt.Errorf("hpack: name too long")
		}
	}
	if pos >= len(data) {
		return "", pos, fmt.Errorf("hpack: unterminated name")
	}
	s := string(data[start:pos])
	return s, pos + 1, nil
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	if size < magicSize+trailerSize {
		return nil, fmt.Errorf("hpack: file too short")
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[:]) != magic {
		return nil, fmt.Errorf("hpack: invalid header magic")
	}

	endPos, ok := findEndBeforePadding(r, size)
	if !ok || endPos < magicSize+trailerSize {
		return nil, fmt.Errorf("hpack: missing trailer magic")
	}

	var tr [trailerSize]byte
	if _, err := r.ReadAt(tr[:], endPos-trailerSize); err != nil {
		return nil, err
	}
	if string(tr[11:15]) != magic {
		return nil, fmt.Errorf("hpack: invalid trailer magic")
	}

	specialInfo := tr[10]
	pa := &parsedArchive{
		specialInfo: specialInfo,
		blockMode:   specialInfo&specialBlock != 0,
		encrypted:   specialInfo&specialEncrypted != 0,
		multipart:   specialInfo&(specialMultipart|specialMultiEnd) != 0,
	}

	if pa.multipart {
		return pa, nil
	}

	var shortTr [shortTrailerSize]byte
	var shortTrailerPos int64
	if specialInfo&specialSecured != 0 {
		// Secured archive: checksum field in final trailer holds secInfoLen;
		// real 10-byte short trailer precedes secInfoLen + 2 bytes before the 5-byte tail.
		secInfoLen := int64(binary.BigEndian.Uint16(tr[8:10]))
		shortTrailerPos = endPos - trailerSize - secInfoLen - 2
		if shortTrailerPos < magicSize {
			return nil, fmt.Errorf("hpack: security trailer exceeds archive bounds")
		}
		if _, err := r.ReadAt(shortTr[:], shortTrailerPos); err != nil {
			return nil, err
		}
	} else {
		shortTrailerPos = endPos - trailerSize
		copy(shortTr[:], tr[:shortTrailerSize])
	}

	noDirHdrs := int(binary.BigEndian.Uint16(shortTr[0:2]))
	noFileHdrs := int(binary.BigEndian.Uint16(shortTr[2:4]))
	dirInfoSize := int64(binary.BigEndian.Uint32(shortTr[4:8]))
	wantCRC := binary.BigEndian.Uint16(shortTr[8:10])

	if dirInfoSize < 0 || dirInfoSize > maxDirBlockSize {
		return nil, fmt.Errorf("hpack: invalid directory block size %d", dirInfoSize)
	}
	dirStart := shortTrailerPos - dirInfoSize
	if dirStart < magicSize {
		return nil, fmt.Errorf("hpack: directory block precedes archive header")
	}

	if pa.encrypted {
		return pa, nil
	}

	dirBlock, err := archiveutil.ReadSlice(r, size, dirStart, dirInfoSize)
	if err != nil {
		return nil, err
	}

	// Verify directory block CRC-16/ARC covering dirBlock + shortTr[0:8].
	gotCRC := crc16.ChecksumARC(dirBlock)
	gotCRC = crc16.UpdateARC(gotCRC, shortTr[:trailerCheckBytes])
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("hpack: directory CRC-16 mismatch (got %04x, want %04x)", gotCRC, wantCRC)
	}

	pos := 0

	// 1. Parse directory headers (1-indexed; 0 is root).
	dirs := make([]dirRecord, noDirHdrs)
	var totalDirData int64
	for i := 0; i < noDirHdrs; i++ {
		if pos >= len(dirBlock) {
			return nil, fmt.Errorf("hpack: truncated directory header %d", i)
		}
		di := dirBlock[pos]
		pos++
		var parentIdx uint16
		var dataLen uint32
		switch di & dirOtherMask {
		case dirOther00:
			parentIdx = 0
			dataLen = 0
		case dirOtherBB:
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated directory header %d", i)
			}
			parentIdx = uint16(dirBlock[pos])
			dataLen = uint32(dirBlock[pos+1])
			pos += 2
		case dirOtherBW:
			if pos+3 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated directory header %d", i)
			}
			parentIdx = uint16(dirBlock[pos])
			dataLen = uint32(binary.BigEndian.Uint16(dirBlock[pos+1 : pos+3]))
			pos += 3
		case dirOtherWL:
			if pos+6 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated directory header %d", i)
			}
			parentIdx = binary.BigEndian.Uint16(dirBlock[pos : pos+2])
			dataLen = binary.BigEndian.Uint32(dirBlock[pos+2 : pos+6])
			pos += 6
		}
		if pos+4 > len(dirBlock) {
			return nil, fmt.Errorf("hpack: truncated directory timestamp %d", i)
		}
		dirTime := binary.BigEndian.Uint32(dirBlock[pos : pos+4])
		pos += 4

		hType := uint16(dirTypeNormal)
		if di&dirSpecial != 0 {
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated special dir type %d", i)
			}
			hType = binary.BigEndian.Uint16(dirBlock[pos : pos+2])
			pos += 2
		}
		if di&dirLinked != 0 {
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated linked dir ID %d", i)
			}
			pos += 2
		}

		var modTime time.Time
		if dirTime != 0 {
			modTime = time.Unix(int64(dirTime), 0).UTC()
		}
		dirs[i] = dirRecord{
			dirInfo:     di,
			parentIndex: parentIdx,
			dataLen:     dataLen,
			modTime:     modTime,
			hType:       hType,
		}
		totalDirData += int64(dataLen)
	}

	// 2. Parse file headers.
	files := make([]fileRecord, noFileHdrs)
	dataOff := int64(magicSize)
	for i := 0; i < noFileHdrs; i++ {
		if pos+2 > len(dirBlock) {
			return nil, fmt.Errorf("hpack: truncated file header %d", i)
		}
		ai := binary.BigEndian.Uint16(dirBlock[pos : pos+2])
		pos += 2

		var dirIdx uint16
		var auxLen uint32
		switch ai & archOtherMask {
		case archOther00:
			dirIdx = 0
			auxLen = 0
		case archOtherBB:
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated file header %d", i)
			}
			dirIdx = uint16(dirBlock[pos])
			auxLen = uint32(dirBlock[pos+1])
			pos += 2
		case archOtherBW:
			if pos+3 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated file header %d", i)
			}
			dirIdx = uint16(dirBlock[pos])
			auxLen = uint32(binary.BigEndian.Uint16(dirBlock[pos+1 : pos+3]))
			pos += 3
		case archOtherWL:
			if pos+6 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated file header %d", i)
			}
			dirIdx = binary.BigEndian.Uint16(dirBlock[pos : pos+2])
			auxLen = binary.BigEndian.Uint32(dirBlock[pos+2 : pos+6])
			pos += 6
		}

		if pos+4 > len(dirBlock) {
			return nil, fmt.Errorf("hpack: truncated file timestamp %d", i)
		}
		fileTime := binary.BigEndian.Uint32(dirBlock[pos : pos+4])
		pos += 4

		var fileLen uint32
		if ai&archOrigLen != 0 {
			if pos+4 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated file length %d", i)
			}
			fileLen = binary.BigEndian.Uint32(dirBlock[pos : pos+4])
			pos += 4
		} else {
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated file length %d", i)
			}
			fileLen = uint32(binary.BigEndian.Uint16(dirBlock[pos : pos+2]))
			pos += 2
		}

		var dataLen uint32
		if ai&archCoprLen != 0 {
			if pos+4 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated data length %d", i)
			}
			dataLen = binary.BigEndian.Uint32(dirBlock[pos : pos+4])
			pos += 4
		} else {
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated data length %d", i)
			}
			dataLen = uint32(binary.BigEndian.Uint16(dirBlock[pos : pos+2]))
			pos += 2
		}

		hType := uint16(typeNormal)
		if ai&archSpecial != 0 {
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated special file type %d", i)
			}
			hType = binary.BigEndian.Uint16(dirBlock[pos : pos+2])
			pos += 2
		}

		var extraInfo byte
		var extraInfoLen int
		if ai&archExtraInfo != 0 {
			if pos >= len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated extraInfo byte %d", i)
			}
			extraInfo = dirBlock[pos]
			pos++
			extraInfoLen = int(extraInfo & extraLenMask)
		}
		if extraInfo&extraLinked != 0 {
			if pos+2 > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated linkID %d", i)
			}
			pos += 2
		}
		if extraInfoLen > 0 {
			if pos+extraInfoLen > len(dirBlock) {
				return nil, fmt.Errorf("hpack: truncated extraInfo payload %d", i)
			}
			pos += extraInfoLen
		}

		if int64(dataLen)+int64(auxLen) < 0 || dataOff+int64(dataLen)+int64(auxLen) > dirStart {
			return nil, fmt.Errorf("hpack: file %d data exceeds archive bounds", i)
		}
		if int(dirIdx) > noDirHdrs {
			return nil, fmt.Errorf("hpack: file %d has invalid directory index %d", i, dirIdx)
		}

		var modTime time.Time
		if fileTime != 0 {
			modTime = time.Unix(int64(fileTime), 0).UTC()
		}
		files[i] = fileRecord{
			archiveInfo: ai,
			dirIndex:    dirIdx,
			auxDataLen:  auxLen,
			modTime:     modTime,
			fileLen:     fileLen,
			dataLen:     dataLen,
			hType:       hType,
			extraInfo:   extraInfo,
			dataOff:     dataOff,
		}
		dataOff += int64(dataLen) + int64(auxLen)
	}

	if dataOff+totalDirData > dirStart {
		return nil, fmt.Errorf("hpack: directory data exceeds archive bounds")
	}

	// 3. Parse directory names.
	for i := 0; i < noDirHdrs; i++ {
		name, nextPos, err := readNullString(dirBlock, pos, dirs[i].dirInfo&dirUnicode != 0)
		if err != nil {
			return nil, err
		}
		pos = nextPos
		dirs[i].name = name
	}

	// 4. Parse file names.
	for i := 0; i < noFileHdrs; i++ {
		name, nextPos, err := readNullString(dirBlock, pos, files[i].extraInfo&extraUnicode != 0)
		if err != nil {
			return nil, err
		}
		pos = nextPos
		files[i].name = name
	}

	// Resolve full directory paths with cycle detection.
	resolveDir := func(idx uint16) (string, error) {
		var parts []string
		seen := make(map[uint16]bool)
		cur := idx
		for cur != 0 {
			if int(cur) > len(dirs) || seen[cur] {
				return "", fmt.Errorf("hpack: invalid or cyclic directory chain at %d", cur)
			}
			seen[cur] = true
			d := dirs[cur-1]
			part := strings.Trim(d.name, `/\`)
			if part != "" {
				parts = append(parts, part)
			}
			cur = d.parentIndex
		}
		for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
			parts[l], parts[r] = parts[r], parts[l]
		}
		if len(parts) == 0 {
			return "", nil
		}
		return archiveutil.CleanName([]byte(path.Join(parts...)))
	}

	for i := range dirs {
		if dirs[i].hType != dirTypeNormal {
			continue
		}
		full, err := resolveDir(uint16(i + 1))
		if err != nil {
			return nil, err
		}
		dirs[i].fullPath = full
	}

	for i := range files {
		if files[i].hType != typeNormal {
			continue
		}
		var rawPath string
		if files[i].dirIndex != 0 {
			dirPath, err := resolveDir(files[i].dirIndex)
			if err != nil {
				return nil, err
			}
			if dirPath != "" {
				rawPath = dirPath + "/" + files[i].name
			} else {
				rawPath = files[i].name
			}
		} else {
			rawPath = files[i].name
		}
		clean, err := archiveutil.CleanName([]byte(rawPath))
		if err != nil || clean == "" {
			return nil, fmt.Errorf("hpack: invalid file name %q", rawPath)
		}
		files[i].fullPath = clean
	}

	pa.dirs = dirs
	pa.files = files
	return pa, nil
}

func methodName(ai uint16, blockMode bool) string {
	switch ai & archStorage {
	case formatStored:
		return "Stored"
	case formatPacked:
		if blockMode {
			return "LZA (Block)"
		}
		return "LZA"
	default:
		return fmt.Sprintf("Unknown(%d)", (ai&archStorage)>>6)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	pa, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "HPAK"
	if pa.blockMode {
		variant = "HPAK (Block)"
	} else if pa.specialInfo&specialSecured != 0 {
		variant = "HPAK (Signed)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	pa, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	if pa.multipart {
		return nil, fmt.Errorf("hpack: multi-part archives are not supported")
	}
	if pa.encrypted {
		return nil, fmt.Errorf("hpack: encrypted archives are not supported")
	}
	var out []format.Entry
	for _, d := range pa.dirs {
		if d.hType != dirTypeNormal || d.fullPath == "" {
			continue
		}
		out = append(out, format.Entry{
			Name:    d.fullPath,
			ModTime: d.modTime,
			Method:  "Dir",
			IsDir:   true,
		})
	}
	for _, fr := range pa.files {
		if fr.hType != typeNormal {
			continue
		}
		out = append(out, format.Entry{
			Name:           fr.fullPath,
			Size:           int64(fr.fileLen),
			CompressedSize: int64(fr.dataLen),
			ModTime:        fr.modTime,
			Method:         methodName(fr.archiveInfo, pa.blockMode),
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	pa, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	if pa.multipart {
		return fmt.Errorf("hpack: multi-part archives are not supported")
	}
	if pa.encrypted {
		return fmt.Errorf("hpack: encrypted archives are not supported")
	}

	for _, d := range pa.dirs {
		if d.hType != dirTypeNormal || d.fullPath == "" {
			continue
		}
		if err := sink.WriteEntry(format.Entry{
			Name:    d.fullPath,
			ModTime: d.modTime,
			Method:  "Dir",
			IsDir:   true,
		}, bytes.NewReader(nil)); err != nil {
			return err
		}
	}

	var blockDec lzaDecoder
	for _, fr := range pa.files {
		isNormal := fr.hType == typeNormal
		storage := fr.archiveInfo & archStorage

		// In block mode, every packed stream (even non-normal comments) must be
		// decoded sequentially so the shared LZA window and models stay in sync.
		if !isNormal && !(pa.blockMode && storage == formatPacked) {
			continue
		}

		if fr.extraInfo&extraEncrypted != 0 {
			return fmt.Errorf("hpack: entry %q is encrypted (not supported)", fr.fullPath)
		}
		origSize, err := archiveutil.CheckOutputSize(int64(fr.fileLen), 0)
		if err != nil {
			return fmt.Errorf("hpack: %w", err)
		}
		if storage >= formatUnknown {
			return fmt.Errorf("hpack: unsupported compression method %d", storage>>6)
		}

		var payload []byte
		var crcVal uint32
		hasCRC := false

		switch storage {
		case formatStored:
			if fr.dataLen == 0 {
				if origSize != 0 {
					return fmt.Errorf("hpack: stored entry %q has zero data length for size %d", fr.fullPath, origSize)
				}
			} else {
				if fr.dataLen < 2 {
					return fmt.Errorf("hpack: stored entry %q too short for CRC-16", fr.fullPath)
				}
				raw, err := archiveutil.ReadSlice(r, size, fr.dataOff, int64(fr.dataLen))
				if err != nil {
					return err
				}
				payload = raw[:len(raw)-2]
				wantCRC := binary.BigEndian.Uint16(raw[len(raw)-2:])
				if len(payload) != origSize {
					return fmt.Errorf("hpack: stored entry %q length mismatch (%d != %d)", fr.fullPath, len(payload), origSize)
				}
				if gotCRC := crc16.ChecksumARC(payload); gotCRC != wantCRC {
					return fmt.Errorf("hpack: CRC-16 mismatch on %q (got %04x, want %04x)", fr.fullPath, gotCRC, wantCRC)
				}
				crcVal = uint32(wantCRC)
				hasCRC = true
			}

		case formatPacked:
			comp, err := archiveutil.ReadSlice(r, size, fr.dataOff, int64(fr.dataLen))
			if err != nil {
				return err
			}
			isText := fr.archiveInfo&archIsText != 0
			if pa.blockMode {
				payload, err = blockDec.unpack(comp, origSize, isText, true)
			} else {
				var dec lzaDecoder
				payload, err = dec.unpack(comp, origSize, isText, false)
			}
			if err != nil {
				return fmt.Errorf("hpack: LZA decode failed on %q: %w", fr.fullPath, err)
			}
		}

		if !isNormal {
			continue
		}

		if err := sink.WriteEntry(format.Entry{
			Name:           fr.fullPath,
			Size:           int64(fr.fileLen),
			CompressedSize: int64(fr.dataLen),
			ModTime:        fr.modTime,
			Method:         methodName(fr.archiveInfo, pa.blockMode),
			CRC:            crcVal,
			HasCRC:         hasCRC,
		}, bytes.NewReader(payload)); err != nil {
			return err
		}
	}
	return nil
}

// Package hit implements native extraction for Bogdan Ureche's HIT 2.x (.hit)
// DOS shareware archiver, supporting Stored (mode 0), hit-1 fixed-bit LZ77
// (mode 1), and hit-2/hit-3 block-based LZ77 with reverse-canonical Huffman
// coding (mode 3), with both CRC-16/ARC and CRC-32/IEEE verification.
package hit

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic          = "UB"
	minHeaderLen   = 26  // 25 fixed bytes + at least 1-byte filename
	maxHeaderLen   = 282 // 0x11a (HIT 2.10 upper bound)
	flagEncrypted  = 0x80
	flagCRC32      = 0x40
	flagReserved   = 0x20
	flagModeMask   = 0x1F
	modeStored     = 0
	modeFixedLZ    = 1 // hit-1
	modeHuffmanLZ  = 3 // hit-2 / hit-3
	windowSize     = 32768
	windowMask     = windowSize - 1
	numLitSyms     = 288 // 0..255 literals, 256..284 length slots, 287 EOB
	numDistSyms    = 64  // 0..43 distance slots
	numAllLens     = numLitSyms + numDistSyms
	symEOB         = 287
	maxCodeLen     = 13
	decodeTableLen = 1 << maxCodeLen // 8192
	maxMembers     = 65536
)

var (
	// Length slot base offsets and extra bit counts (DSEG 0x18e, 0x1ca).
	lenBase = [29]int{
		0, 1, 2, 3, 4, 5, 6, 7,
		8, 10, 12, 14, 16, 20, 24, 28,
		32, 40, 48, 56, 64, 80, 96, 112,
		128, 160, 192, 224, 255,
	}
	lenExtra = [29]int{
		0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4,
		5, 5, 5, 5, 0,
	}

	// Distance slot base offsets and extra bit counts (DSEG 0x204, 0x25e).
	distBase = [44]int{
		0, 1, 2, 3, 4, 5, 6, 8,
		10, 12, 16, 20, 24, 32, 40, 48,
		64, 80, 96, 128, 160, 192, 256, 320,
		384, 512, 640, 768, 1024, 1280, 1536, 2048,
		2560, 3072, 4096, 5120, 6144, 8192, 10240, 12288,
		16384, 20480, 24576, 28672,
	}
	distExtra = [44]int{
		0, 0, 0, 0, 0, 0, 1, 1,
		1, 2, 2, 2, 3, 3, 3, 4,
		4, 4, 5, 5, 5, 6, 6, 6,
		7, 7, 7, 8, 8, 8, 9, 9,
		9, 10, 10, 10, 11, 11, 11, 12,
		12, 12, 12, 12,
	}

	// Code-length alphabet permutation order (DSEG 0x1692, 17 symbols).
	clOrder = [17]int{
		6, 0, 5, 7, 8, 14, 15, 16, 4, 3, 9, 10, 11, 12, 13, 2, 1,
	}
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for HIT (.hit) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "hit" }
func (f *Format) Name() string         { return "HIT Archive" }
func (f *Format) Extensions() []string { return []string{"hit"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name      string
	compSize  int64
	origSize  int64
	modTime   time.Time
	dosAttr   uint16
	flags     byte
	mode      byte
	minMatch  byte
	version   byte
	useCRC32  bool
	encrypted bool
	crc32Val  uint32
	crc16Val  uint16
	dataOff   int64
}

func headerChecksum(hdr []byte) byte {
	var sum byte = hdr[0] + hdr[1]
	for i := 3; i < len(hdr); i++ {
		sum += hdr[i]
	}
	return sum
}

func isPrintableDOSPath(b []byte) bool {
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

func dosDateTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	sec := int(dosTime&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
}

func readMemberHeader(r io.ReaderAt, size int64, pos int64) (member, int64, bool, error) {
	if pos >= size {
		return member{}, pos, true, nil
	}
	if size-pos < 2 {
		return member{}, pos, false, errors.New("hit: truncated member header length")
	}
	var lenBuf [2]byte
	if _, err := r.ReadAt(lenBuf[:], pos); err != nil {
		return member{}, pos, false, err
	}
	hdrLen := int(binary.LittleEndian.Uint16(lenBuf[:]))
	if hdrLen == 0 {
		return member{}, pos + 2, true, nil
	}
	if hdrLen < minHeaderLen || hdrLen > maxHeaderLen {
		return member{}, pos, false, fmt.Errorf("hit: invalid header length %d", hdrLen)
	}
	if pos+int64(hdrLen) > size {
		return member{}, pos, false, errors.New("hit: truncated member header")
	}

	hdr := make([]byte, hdrLen)
	if _, err := r.ReadAt(hdr, pos); err != nil {
		return member{}, pos, false, err
	}
	if headerChecksum(hdr) != hdr[2] {
		return member{}, pos, false, errors.New("hit: header checksum mismatch")
	}

	flags := hdr[3]
	mode := flags & flagModeMask
	minMatch := hdr[4]
	compSize := int64(binary.LittleEndian.Uint32(hdr[5:9]))
	origSize := int64(binary.LittleEndian.Uint32(hdr[9:13]))
	dosTime := binary.LittleEndian.Uint16(hdr[13:15])
	dosDate := binary.LittleEndian.Uint16(hdr[15:17])
	dosAttr := binary.LittleEndian.Uint16(hdr[17:19])
	ver := hdr[19]
	nameLen := int(hdr[24])
	if nameLen == 0 || 25+nameLen > hdrLen {
		return member{}, pos, false, errors.New("hit: invalid filename length in header")
	}
	rawName := hdr[25 : 25+nameLen]
	if !isPrintableDOSPath(rawName) {
		return member{}, pos, false, errors.New("hit: non-printable filename in header")
	}

	dataOff := pos + int64(hdrLen)
	if compSize < 0 || dataOff+compSize > size {
		return member{}, pos, false, errors.New("hit: member payload exceeds archive bounds")
	}

	cleanName, err := archiveutil.CleanName(rawName)
	if err != nil {
		return member{}, pos, false, fmt.Errorf("hit: invalid filename: %w", err)
	}

	m := member{
		name:      cleanName,
		compSize:  compSize,
		origSize:  origSize,
		modTime:   dosDateTime(dosDate, dosTime),
		dosAttr:   dosAttr,
		flags:     flags,
		mode:      mode,
		minMatch:  minMatch,
		version:   ver,
		useCRC32:  flags&flagCRC32 != 0,
		encrypted: flags&flagEncrypted != 0,
		crc32Val:  binary.LittleEndian.Uint32(hdr[20:24]),
		crc16Val:  binary.LittleEndian.Uint16(hdr[22:24]),
		dataOff:   dataOff,
	}
	return m, dataOff + compSize, false, nil
}

func validMemberParams(m member) bool {
	if m.flags&flagReserved != 0 {
		return false
	}
	if m.version == 0 || m.version > 4 {
		return false
	}
	switch m.mode {
	case modeStored:
		return m.minMatch == 0 && m.compSize == m.origSize
	case modeFixedLZ, modeHuffmanLZ:
		return m.minMatch >= 1 && m.minMatch <= 3
	default:
		return false
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 2+minHeaderLen {
		return nil, errors.New("hit: archive too small")
	}
	var sig [2]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return nil, err
	}
	if string(sig[:]) != magic {
		return nil, errors.New("hit: invalid signature")
	}

	var members []member
	pos := int64(2)
	for pos < size {
		if len(members) >= maxMembers {
			return nil, errors.New("hit: too many members")
		}
		m, nextPos, eof, err := readMemberHeader(r, size, pos)
		if err != nil {
			return nil, err
		}
		if eof {
			break
		}
		members = append(members, m)
		pos = nextPos
	}
	if len(members) == 0 {
		return nil, errors.New("hit: empty archive")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 2+minHeaderLen {
		return format.ProbeResult{}
	}
	var sig [2]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil || string(sig[:]) != magic {
		return format.ProbeResult{}
	}
	m, nextPos, eof, err := readMemberHeader(r, size, 2)
	if err != nil || eof || !validMemberParams(m) {
		return format.ProbeResult{}
	}
	// Because "UB" is only 2 bytes, also verify what immediately follows the
	// first member: exact EOF, a 0x0000 end-of-archive marker, or another
	// checksum-valid HIT member header.
	if nextPos < size {
		m2, _, eof2, err2 := readMemberHeader(r, size, nextPos)
		if err2 != nil {
			return format.ProbeResult{}
		}
		if !eof2 && !validMemberParams(m2) {
			return format.ProbeResult{}
		}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "HIT 2.x"}
}

func methodName(m member) string {
	switch m.mode {
	case modeStored:
		return "stored"
	case modeFixedLZ:
		return "hit-1"
	case modeHuffmanLZ:
		if m.minMatch >= 3 {
			return "hit-3"
		}
		return "hit-2"
	default:
		return fmt.Sprintf("mode-%d", m.mode)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		crcVal := m.crc32Val
		if !m.useCRC32 {
			crcVal = uint32(m.crc16Val)
		}
		entries = append(entries, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			IsDir:          m.dosAttr&0x10 != 0 && m.origSize == 0,
			Method:         methodName(m),
			CRC:            crcVal,
			HasCRC:         true,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.origSize > 0 {
			if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
				return fmt.Errorf("hit: entry %q: %w", m.name, err)
			}
		}
		if m.encrypted {
			return fmt.Errorf("hit: entry %q is password-encrypted", m.name)
		}

		crcVal := m.crc32Val
		if !m.useCRC32 {
			crcVal = uint32(m.crc16Val)
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			IsDir:          m.dosAttr&0x10 != 0 && m.origSize == 0,
			Method:         methodName(m),
			CRC:            crcVal,
			HasCRC:         true,
		}

		if entry.IsDir {
			if err := sink.WriteEntry(entry, nil); err != nil {
				return err
			}
			continue
		}

		comp, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
		if err != nil {
			return fmt.Errorf("hit: read %q: %w", m.name, err)
		}

		var out []byte
		switch m.mode {
		case modeStored:
			if m.compSize != m.origSize {
				return fmt.Errorf("hit: stored entry %q size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			out = comp
		case modeFixedLZ:
			out, err = decodeFixedLZ(comp, m.origSize, int(m.minMatch))
			if err != nil {
				return fmt.Errorf("hit: decode hit-1 %q: %w", m.name, err)
			}
		case modeHuffmanLZ:
			out, err = decodeHuffmanLZ(comp, m.origSize, int(m.minMatch))
			if err != nil {
				return fmt.Errorf("hit: decode hit-2/3 %q: %w", m.name, err)
			}
		default:
			return fmt.Errorf("hit: unsupported compression mode %d in %q", m.mode, m.name)
		}

		if m.useCRC32 {
			if got := crc32.ChecksumIEEE(out); got != m.crc32Val {
				return fmt.Errorf("hit: CRC-32 mismatch on %q (got 0x%08x, want 0x%08x)", m.name, got, m.crc32Val)
			}
		} else {
			if got := crc16.ChecksumARC(out); got != m.crc16Val {
				return fmt.Errorf("hit: CRC-16 mismatch on %q (got 0x%04x, want 0x%04x)", m.name, got, m.crc16Val)
			}
		}

		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

// hitBitReader reads 16-bit little-endian words from src and emits bits MSB-first,
// matching HIT.EXE seg 0x824.
type hitBitReader struct {
	src  []byte
	pos  int
	word uint16
	left int
}

func (b *hitBitReader) refill() error {
	if b.pos >= len(b.src) {
		return io.ErrUnexpectedEOF
	}
	if b.pos+2 <= len(b.src) {
		b.word = binary.LittleEndian.Uint16(b.src[b.pos : b.pos+2])
		b.pos += 2
	} else {
		b.word = uint16(b.src[b.pos])
		b.pos++
	}
	b.left = 16
	return nil
}

func (b *hitBitReader) readBit() (uint16, error) {
	if b.left == 0 {
		if err := b.refill(); err != nil {
			return 0, err
		}
	}
	bit := (b.word >> 15) & 1
	b.word <<= 1
	b.left--
	return bit, nil
}

func (b *hitBitReader) readBits(n int) (int, error) {
	if n == 0 {
		return 0, nil
	}
	var val int
	for i := 0; i < n; i++ {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		val = (val << 1) | int(bit)
	}
	return val, nil
}

func decodeFixedLZ(src []byte, origSize int64, minMatch int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	if minMatch < 1 || minMatch > 3 {
		return nil, fmt.Errorf("invalid minMatch %d", minMatch)
	}
	if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
		return nil, err
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	var win [windowSize]byte
	wpos := 0
	br := &hitBitReader{src: src}

	for int64(len(out)) < origSize {
		flag, err := br.readBit()
		if err != nil {
			return nil, err
		}
		if flag == 1 {
			v, err := br.readBits(8)
			if err != nil {
				return nil, err
			}
			b := byte(v)
			win[wpos] = b
			wpos = (wpos + 1) & windowMask
			out = append(out, b)
			continue
		}

		lenSlot, err := br.readBits(5)
		if err != nil {
			return nil, err
		}
		if lenSlot >= len(lenBase) {
			return nil, fmt.Errorf("invalid length slot %d", lenSlot)
		}
		extraL, err := br.readBits(lenExtra[lenSlot])
		if err != nil {
			return nil, err
		}
		matchLen := lenBase[lenSlot] + extraL + minMatch + 1

		distSlot, err := br.readBits(6)
		if err != nil {
			return nil, err
		}
		if distSlot >= len(distBase) {
			return nil, fmt.Errorf("invalid distance slot %d", distSlot)
		}
		extraD, err := br.readBits(distExtra[distSlot])
		if err != nil {
			return nil, err
		}
		dist := distBase[distSlot] + 1 + extraD

		if int64(len(out))+int64(matchLen) > origSize {
			return nil, errors.New("match exceeds original size")
		}
		srcPos := (wpos - dist) & windowMask
		for i := 0; i < matchLen; i++ {
			b := win[srcPos]
			srcPos = (srcPos + 1) & windowMask
			win[wpos] = b
			wpos = (wpos + 1) & windowMask
			out = append(out, b)
		}
	}
	return out, nil
}

// hitHuffTree implements HIT 2.10's reverse-canonical 13-bit prefix Huffman
// decoder (seg 0x583).
type hitHuffTree struct {
	tabSym [decodeTableLen]uint16
	tabLen [decodeTableLen]byte // 13 - codeLen, or 0xFF if unused
	empty  bool
}

func buildHuffTree(lens []byte) (*hitHuffTree, error) {
	t := &hitHuffTree{}
	for i := range t.tabLen {
		t.tabLen[i] = 0xFF
	}

	active := 0
	minLen := 255
	maxLen := 0
	for _, ln := range lens {
		if ln == 0 {
			continue
		}
		if ln > maxCodeLen {
			return nil, fmt.Errorf("bad tree code length %d", ln)
		}
		active++
		if int(ln) < minLen {
			minLen = int(ln)
		}
		if int(ln) > maxLen {
			maxLen = int(ln)
		}
	}
	if active == 0 {
		t.empty = true
		return t, nil
	}
	if active < 2 {
		minLen = 1
		maxLen = 1
	}

	nextCode := uint16(0xFFFF)
	for l := minLen; l <= maxLen; l++ {
		step := uint16(1) << uint(16-l)
		mask := uint16(0xFFFF) << uint(16-l)
		for sym, ln := range lens {
			if int(ln) != l {
				continue
			}
			key := (nextCode & mask) >> 3
			t.tabSym[key] = uint16(sym)
			t.tabLen[key] = byte(maxCodeLen - l)
			nextCode -= step
		}
	}
	return t, nil
}

func (t *hitHuffTree) decode(br *hitBitReader) (int, error) {
	if t.empty {
		return 0, errors.New("bad tree code: empty Huffman tree")
	}
	var key uint16
	for rem := maxCodeLen - 1; rem >= 0; rem-- {
		bit, err := br.readBit()
		if err != nil {
			return 0, err
		}
		key |= bit << uint(rem)
		if t.tabLen[key] == byte(rem) {
			return int(t.tabSym[key]), nil
		}
	}
	return 0, errors.New("bad tree code: invalid Huffman prefix")
}

func readBlockTrees(br *hitBitReader) (*hitHuffTree, *hitHuffTree, error) {
	// 1. Read 17-symbol code-length Huffman tree (seg 0x583:0x0000).
	clCount, err := br.readBits(4)
	if err != nil {
		return nil, nil, err
	}
	clCount += 3
	if clCount >= len(clOrder) {
		return nil, nil, fmt.Errorf("bad tree code: clCount %d out of range", clCount)
	}
	shortFlag, err := br.readBit()
	if err != nil {
		return nil, nil, err
	}
	width := 4
	if shortFlag == 1 {
		width = 3
	}
	var clLens [17]byte
	for i := 0; i <= clCount; i++ {
		v, err := br.readBits(width)
		if err != nil {
			return nil, nil, err
		}
		clLens[clOrder[i]] = byte(v)
	}
	clTree, err := buildHuffTree(clLens[:])
	if err != nil {
		return nil, nil, err
	}

	// 2. RLE-decode all 352 (288 lit/len + 64 dist) code lengths (seg 0x583:0x0079).
	var lens [numAllLens]byte
	idx := 0
	var lastNonZero byte
	for idx < numAllLens {
		sym, err := clTree.decode(br)
		if err != nil {
			return nil, nil, err
		}
		var run int
		switch {
		case sym <= 13:
			lens[idx] = byte(sym)
			run = 1
		case sym == 14:
			extra, err := br.readBits(2)
			if err != nil {
				return nil, nil, err
			}
			run = extra + 3
			if idx+run > numAllLens {
				return nil, nil, errors.New("bad tree code: RLE repeat overflow")
			}
			if idx+run < numAllLens {
				for k := 0; k < run; k++ {
					lens[idx+k] = lastNonZero
				}
			}
		case sym == 15:
			extra, err := br.readBits(3)
			if err != nil {
				return nil, nil, err
			}
			run = extra + 3
			if idx+run > numAllLens {
				return nil, nil, errors.New("bad tree code: zero-run overflow")
			}
		case sym == 16:
			extra, err := br.readBits(7)
			if err != nil {
				return nil, nil, err
			}
			run = extra + 11
			if idx+run > numAllLens {
				return nil, nil, errors.New("bad tree code: long zero-run overflow")
			}
		default:
			return nil, nil, fmt.Errorf("bad tree code: invalid RLE symbol %d", sym)
		}
		if lens[idx] != 0 {
			lastNonZero = lens[idx]
		}
		idx += run
	}
	if idx != numAllLens {
		return nil, nil, errors.New("bad tree code: length count mismatch")
	}

	// Distance code lengths were shifted by +2 by the encoder when non-zero.
	for j := numLitSyms; j < numAllLens; j++ {
		if lens[j] > 0 {
			if lens[j] <= 2 {
				return nil, nil, fmt.Errorf("bad tree code: invalid shifted dist length %d", lens[j])
			}
			lens[j] -= 2
		}
	}

	litTree, err := buildHuffTree(lens[:numLitSyms])
	if err != nil {
		return nil, nil, err
	}
	distTree, err := buildHuffTree(lens[numLitSyms:])
	if err != nil {
		return nil, nil, err
	}
	return litTree, distTree, nil
}

func decodeHuffmanLZ(src []byte, origSize int64, minMatch int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	if minMatch < 1 || minMatch > 3 {
		return nil, fmt.Errorf("invalid minMatch %d", minMatch)
	}
	if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
		return nil, err
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	var win [windowSize]byte
	wpos := 0
	br := &hitBitReader{src: src}

	litTree, distTree, err := readBlockTrees(br)
	if err != nil {
		return nil, err
	}

	for int64(len(out)) < origSize {
		sym, err := litTree.decode(br)
		if err != nil {
			return nil, err
		}
		emptyBlocks := 0
		for sym == symEOB {
			emptyBlocks++
			if emptyBlocks > 16 {
				return nil, errors.New("hit: excessive consecutive EOB blocks")
			}
			litTree, distTree, err = readBlockTrees(br)
			if err != nil {
				return nil, err
			}
			sym, err = litTree.decode(br)
			if err != nil {
				return nil, err
			}
		}

		if sym < 256 {
			b := byte(sym)
			win[wpos] = b
			wpos = (wpos + 1) & windowMask
			out = append(out, b)
			continue
		}

		lenSlot := sym - 256
		if lenSlot >= len(lenBase) {
			return nil, fmt.Errorf("invalid Huffman length slot %d", lenSlot)
		}
		extraL, err := br.readBits(lenExtra[lenSlot])
		if err != nil {
			return nil, err
		}
		matchLen := lenBase[lenSlot] + extraL + minMatch + 1

		distSlot, err := distTree.decode(br)
		if err != nil {
			return nil, err
		}
		if distSlot >= len(distBase) {
			return nil, fmt.Errorf("invalid Huffman distance slot %d", distSlot)
		}
		extraD, err := br.readBits(distExtra[distSlot])
		if err != nil {
			return nil, err
		}
		dist := distBase[distSlot] + 1 + extraD

		if int64(len(out))+int64(matchLen) > origSize {
			return nil, errors.New("match exceeds original size")
		}
		srcPos := (wpos - dist) & windowMask
		for i := 0; i < matchLen; i++ {
			b := win[srcPos]
			srcPos = (srcPos + 1) & windowMask
			win[wpos] = b
			wpos = (wpos + 1) & windowMask
			out = append(out, b)
		}
	}
	return out, nil
}

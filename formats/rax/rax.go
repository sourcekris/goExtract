package rax

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	archiveHdrSize = 12
	memberHdrSize  = 20
	windowSize     = 32768
	windowMask     = windowSize - 1
)

var magic = []byte("ULEB\n")

// Format implements GeCAD RAX v1.02 archive extraction.
type Format struct{}

func init() {
	format.Register(&Format{})
}

func (*Format) ID() string           { return "rax" }
func (*Format) Name() string         { return "RAX (Romanian Archiver eXpert)" }
func (*Format) Extensions() []string { return []string{"rax"} }
func (*Format) Headerless() bool     { return false }

func (*Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < archiveHdrSize {
		return format.ProbeResult{}
	}
	var hdr [archiveHdrSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[0:5], magic) {
		return format.ProbeResult{}
	}
	// Version byte at offset 9 is 0x64 (1.00) in RAX 1.0x.
	if hdr[9] < 0x64 {
		return format.ProbeResult{}
	}
	// If there is a member header, validate its record type (bits 0..2 == 3) and bounds.
	if size >= archiveHdrSize+memberHdrSize {
		var mh [memberHdrSize]byte
		if _, err := r.ReadAt(mh[:], archiveHdrSize); err != nil {
			return format.ProbeResult{}
		}
		if mh[0]&0x07 != 3 {
			return format.ProbeResult{}
		}
		nameLen := int64(mh[2])
		recSize := int64(binary.LittleEndian.Uint32(mh[12:16]))
		if nameLen == 0 || recSize < memberHdrSize+nameLen || archiveHdrSize+recSize > size {
			return format.ProbeResult{}
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("RAX v%d.%02d", hdr[9]/100, hdr[9]%100),
	}
}

type member struct {
	name       string
	origSize   uint32
	payloadOff int64
	payloadLen int64
	crc32      uint32
	modTime    time.Time
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < archiveHdrSize {
		return nil, errors.New("rax: archive truncated")
	}
	var ah [archiveHdrSize]byte
	if _, err := r.ReadAt(ah[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(ah[0:5], magic) {
		return nil, errors.New("rax: invalid archive signature")
	}
	if ah[5] != 0 {
		return nil, errors.New("rax: encrypted archives are not supported")
	}
	if ah[8] != 0 {
		return nil, errors.New("rax: multi-volume archives are not supported")
	}

	var members []member
	off := int64(archiveHdrSize)
	for off < size {
		if off+memberHdrSize > size {
			if len(members) > 0 {
				break
			}
			return nil, errors.New("rax: truncated member header")
		}
		var mh [memberHdrSize]byte
		if _, err := r.ReadAt(mh[:], off); err != nil {
			return nil, err
		}
		recType := mh[0] & 0x07
		if recType != 3 {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("rax: unsupported record type %d", recType)
		}
		nameLen := int64(mh[2])
		dosTime := binary.LittleEndian.Uint16(mh[4:6])
		dosDate := binary.LittleEndian.Uint16(mh[6:8])
		origSize := binary.LittleEndian.Uint32(mh[8:12])
		recSize := int64(binary.LittleEndian.Uint32(mh[12:16]))
		fileCRC := binary.LittleEndian.Uint32(mh[16:20])

		hdrTotal := int64(memberHdrSize) + nameLen
		if nameLen == 0 || recSize < hdrTotal || off+recSize > size {
			return nil, errors.New("rax: invalid member record size")
		}
		nameBytes := make([]byte, nameLen)
		if _, err := r.ReadAt(nameBytes, off+memberHdrSize); err != nil {
			return nil, err
		}
		name := strings.ReplaceAll(string(bytes.TrimRight(nameBytes, "\x00")), "\\", "/")
		name = strings.TrimLeft(name, "/")
		if name == "" {
			return nil, errors.New("rax: empty member filename")
		}
		members = append(members, member{
			name:       name,
			origSize:   origSize,
			payloadOff: off + hdrTotal,
			payloadLen: recSize - hdrTotal,
			crc32:      fileCRC,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
		})
		off += recSize
	}
	return members, nil
}

func (*Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: m.payloadLen,
			ModTime:        m.modTime,
			Method:         "RAX",
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return entries, nil
}

func (*Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		payload := make([]byte, m.payloadLen)
		if m.payloadLen > 0 {
			if _, err := r.ReadAt(payload, m.payloadOff); err != nil {
				return fmt.Errorf("rax: reading %s: %w", m.name, err)
			}
		}
		data, err := decompressRAX(payload, m.origSize)
		if err != nil {
			return fmt.Errorf("rax: decompressing %s: %w", m.name, err)
		}
		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("rax: %s size mismatch: got %d, want %d", m.name, len(data), m.origSize)
		}
		if got := crc32.ChecksumIEEE(data); got != m.crc32 {
			return fmt.Errorf("rax: %s CRC mismatch: got 0x%08x, want 0x%08x", m.name, got, m.crc32)
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: m.payloadLen,
			ModTime:        m.modTime,
			Method:         "RAX",
			CRC:            m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

type huffTable struct {
	// byLen[length][code] -> sym (or -1 if unused), lengths 1..16.
	codes  []uint16
	lens   []uint8
	lookup map[uint32]int // key = (len<<16) | code
}

func buildCanonical(lens []uint8, maxSym int) (*huffTable, error) {
	if maxSym >= len(lens) {
		maxSym = len(lens) - 1
	}
	var blCount [20]uint16
	for sym := 0; sym <= maxSym; sym++ {
		l := lens[sym]
		if l > 16 {
			return nil, fmt.Errorf("invalid huffman code length %d", l)
		}
		if l > 0 {
			blCount[l]++
		}
	}
	var nextCode [20]uint16
	var code uint16
	for bits := 1; bits < 20; bits++ {
		code = (code + blCount[bits-1]) << 1
		nextCode[bits] = code
	}
	ht := &huffTable{
		codes:  make([]uint16, maxSym+1),
		lens:   make([]uint8, maxSym+1),
		lookup: make(map[uint32]int, maxSym+1),
	}
	for sym := 0; sym <= maxSym; sym++ {
		l := lens[sym]
		if l > 0 {
			c := nextCode[l]
			nextCode[l]++
			ht.codes[sym] = c
			ht.lens[sym] = l
			ht.lookup[(uint32(l)<<16)|uint32(c)] = sym
		}
	}
	return ht, nil
}

func buildFixedLitTable() *huffTable {
	lens := make([]uint8, 288)
	for i := 0; i <= 143; i++ {
		lens[i] = 8
	}
	for i := 144; i <= 255; i++ {
		lens[i] = 9
	}
	for i := 256; i <= 279; i++ {
		lens[i] = 7
	}
	for i := 280; i <= 287; i++ {
		lens[i] = 8
	}
	ht, _ := buildCanonical(lens, 287)
	return ht
}

func buildFixedDistTable() *huffTable {
	ht := &huffTable{
		codes:  make([]uint16, 128),
		lens:   make([]uint8, 128),
		lookup: make(map[uint32]int, 128),
	}
	for i := 0; i < 128; i++ {
		ht.codes[i] = uint16(i)
		ht.lens[i] = 7
		ht.lookup[(7<<16)|uint32(i)] = i
	}
	return ht
}

var (
	fixedLitTable  = buildFixedLitTable()
	fixedDistTable = buildFixedDistTable()
)

// unpackTreeLZP implements RAX's 2048-entry hash-predictor tree unpacker (0x1A853).
func unpackTreeLZP(src []byte) ([]byte, int) {
	var table [2048]byte
	var hash uint16
	inPos := 0
	rem := len(src)
	out := make([]byte, 0, len(src)*2)
	nextByte := func() byte {
		if inPos < len(src) {
			b := src[inPos]
			inPos++
			return b
		}
		inPos++
		return 0
	}
	for rem > 0 {
		flags := nextByte()
		for bit := 0; bit < 8 && rem > 0; bit++ {
			var b byte
			if (flags & (1 << uint(bit))) != 0 {
				b = table[hash]
			} else {
				b = nextByte()
				table[hash] = b
				if rem == 0 {
					break
				}
				rem--
			}
			out = append(out, b)
			hash = ((hash << 3) ^ uint16(b)) & 0x7FB
		}
		rem--
	}
	if len(out) == 0 {
		return nil, -1
	}
	return out, len(out) - 1
}

type raxReader struct {
	data   []byte
	pos    int
	bitBuf uint16
	bitRem int
}

func (r *raxReader) readByte() byte {
	if r.pos >= len(r.data) {
		return 0
	}
	b := r.data[r.pos]
	r.pos++
	return b
}

func (r *raxReader) readU16LE() uint16 {
	lo := uint16(r.readByte())
	hi := uint16(r.readByte())
	return lo | (hi << 8)
}

func (r *raxReader) initBits() {
	r.bitBuf = r.readU16LE()
	r.bitRem = 16
}

func (r *raxReader) readBit() uint16 {
	r.bitRem--
	b := (r.bitBuf >> uint(r.bitRem)) & 1
	if r.bitRem <= 0 {
		r.bitBuf = r.readU16LE()
		r.bitRem = 16
	}
	return b
}

func (r *raxReader) readBits(n int) int {
	var v uint16
	if r.bitRem >= n {
		r.bitRem -= n
		v = (r.bitBuf >> uint(r.bitRem)) & uint16((1<<uint(n))-1)
	} else {
		need := n - r.bitRem
		v = (r.bitBuf & uint16((1<<uint(r.bitRem))-1)) << uint(need)
		r.bitBuf = r.readU16LE()
		r.bitRem = 16 - need
		v |= (r.bitBuf >> uint(r.bitRem)) & uint16((1<<uint(need))-1)
	}
	if r.bitRem <= 0 {
		r.bitBuf = r.readU16LE()
		r.bitRem = 16
	}
	return int(v)
}

func (r *raxReader) decodeSym(ht *huffTable) (int, error) {
	var code uint16
	for l := 1; l <= 16; l++ {
		code = (code << 1) | r.readBit()
		if sym, ok := ht.lookup[(uint32(l)<<16)|uint32(code)]; ok {
			return sym, nil
		}
	}
	return 0, errors.New("invalid huffman code")
}

func (r *raxReader) readDynTree() (*huffTable, error) {
	packedLen := int(r.readU16LE())
	if packedLen == 0 || packedLen > 3000 || r.pos+packedLen > len(r.data) {
		return nil, fmt.Errorf("invalid dynamic tree length %d", packedLen)
	}
	packed := r.data[r.pos : r.pos+packedLen]
	r.pos += packedLen
	unpacked, n := unpackTreeLZP(packed)
	if n < 0 || n > 2000 {
		return nil, fmt.Errorf("invalid unpacked tree length %d", n)
	}
	lens := make([]uint8, (n+1)*2)
	for i := 0; i <= n; i++ {
		b := unpacked[i]
		lens[2*i] = (b >> 4) & 0x0F
		lens[2*i+1] = b & 0x0F
	}
	return buildCanonical(lens, 2*n)
}

func decompressRAX(payload []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 && len(payload) == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	br := &raxReader{data: payload}
	var win [windowSize]byte
	wPos := 0
	out := make([]byte, 0, initCap)

	emit := func(b byte) {
		win[wPos] = b
		wPos = (wPos + 1) & windowMask
		out = append(out, b)
	}

	for br.pos < len(payload) {
		if len(payload)-br.pos < 5 {
			break
		}
		tokCount := int(br.readU16LE())
		matchCount := int(br.readU16LE())
		blockType := br.readByte()

		switch blockType {
		case 0:
			if len(payload)-br.pos < 2 {
				return nil, errors.New("truncated store block")
			}
			storeLen := int(br.readU16LE())
			if br.pos+storeLen > len(payload) {
				return nil, errors.New("store block exceeds payload")
			}
			for i := 0; i < storeLen; i++ {
				emit(payload[br.pos+i])
			}
			br.pos += storeLen

		case 1, 2:
			var litTable, distTable *huffTable
			var err error
			if blockType == 2 {
				litTable, err = br.readDynTree()
				if err != nil {
					return nil, fmt.Errorf("lit tree: %w", err)
				}
			} else {
				litTable = fixedLitTable
			}
			if matchCount > 0 {
				if blockType == 2 {
					distTable, err = br.readDynTree()
					if err != nil {
						return nil, fmt.Errorf("dist tree: %w", err)
					}
				} else {
					distTable = fixedDistTable
				}
			}
			if tokCount > 0 || matchCount > 0 {
				br.initBits()
				tokSeen := 0
				matchSeen := 0
				for tokSeen < tokCount || matchSeen < matchCount {
					tokSeen++
					sym, err := br.decodeSym(litTable)
					if err != nil {
						return nil, err
					}
					if sym < 256 {
						emit(byte(sym))
					} else {
						if distTable == nil {
							return nil, errors.New("match token without distance table")
						}
						matchSeen++
						lenLo := br.readBits(3)
						matchLen := ((sym - 256) << 3) | lenLo + 3
						dHi, err := br.decodeSym(distTable)
						if err != nil {
							return nil, err
						}
						dLo := br.readBits(8)
						dist := (dHi << 8) | dLo
						srcPos := (wPos - dist - 1) & windowMask
						for k := 0; k < matchLen; k++ {
							b := win[srcPos]
							srcPos = (srcPos + 1) & windowMask
							emit(b)
						}
					}
					if uint32(len(out)) > origSize {
						return nil, errors.New("output exceeds original size")
					}
				}
			}

		default:
			return nil, fmt.Errorf("unsupported block type %d", blockType)
		}

		// End-of-block flag (0x15CEE..0x15E28).
		if br.pos >= len(payload) {
			break
		}
		flag := br.readU16LE()
		if flag != 0xFF01 && flag != 0xFF00 {
			_ = br.readU16LE()
		}
		if (flag & 0xFF) != 0 {
			break
		}
	}
	return out, nil
}

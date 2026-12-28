package lim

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
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	limArchiveHeaderSize = 8
	limSigDir            = 0xD180
	limSigFile           = 0xF123
	limSigEOF            = 0xF813

	limMethodStore = 0
	limMethodLZ    = 1

	limWinSize = 32768
	limWinMask = limWinSize - 1
)

var (
	limMagic = [3]byte{'L', 'M', 0x1A}

	// Static tables extracted from LIMIT.EXE v1.2 (0x60B3..0x617A).
	limShortDistBase = [13]uint16{
		0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048,
	}
	limDistBase = [29]uint16{
		0, 1, 2, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256,
		384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576,
	}
	limDistExt = [29]uint8{
		0, 0, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7,
		7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
	}
	limDefaultDistLens = [29]uint8{
		4, 6, 6, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
		5, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	}
	limLenBase = [28]uint8{
		4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 16, 18, 20, 24, 28, 32,
		36, 44, 52, 60, 68, 84, 100, 116, 132, 164, 196, 228,
	}
	limLenExt = [28]uint8{
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
	}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for J.Y. Lim's LIMIT v1.0–v1.2 (.lim)
// archives, supporting Store (method 0) and LIMIT's 32 KiB LZSS + reversed-
// canonical Huffman + match-length prediction codec (method 1) with IEEE CRC-32.
type Format struct{}

func (f *Format) ID() string           { return "lim" }
func (f *Format) Name() string         { return "LIMIT Archive (LIM)" }
func (f *Format) Extensions() []string { return []string{"lim"} }
func (f *Format) Headerless() bool     { return false }

type limMember struct {
	name     string
	method   byte
	origSize uint32
	compSize uint32
	modTime  time.Time
	attr     uint16
	crc32    uint32
	dataOff  int64
	isDir    bool
}

func (m limMember) methodName() string {
	switch m.method {
	case limMethodStore:
		return "Store"
	case limMethodLZ:
		return "LIMIT-LZ"
	default:
		return fmt.Sprintf("LIMIT-M%d", m.method)
	}
}

func parseLIM(r io.ReaderAt, size int64) (byte, []limMember, error) {
	if size < limArchiveHeaderSize+5 {
		return 0, nil, fmt.Errorf("lim: archive too small (%d bytes)", size)
	}
	var hdr [limArchiveHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, nil, err
	}
	if !bytes.Equal(hdr[:3], limMagic[:]) {
		return 0, nil, fmt.Errorf("lim: invalid magic")
	}
	arcHdrLen := int64(binary.LittleEndian.Uint16(hdr[3:5]))
	if arcHdrLen < limArchiveHeaderSize || arcHdrLen >= size {
		return 0, nil, fmt.Errorf("lim: invalid archive header length %d", arcHdrLen)
	}
	ver := hdr[5]

	var members []limMember
	curDir := ""
	off := arcHdrLen
	sawEOF := false

	for off < size {
		if off+4 > size {
			return 0, nil, fmt.Errorf("lim: truncated record header at offset %d", off)
		}
		var rh [4]byte
		if _, err := r.ReadAt(rh[:], off); err != nil {
			return 0, nil, err
		}
		sig := binary.LittleEndian.Uint16(rh[0:2])
		hlen := int(binary.LittleEndian.Uint16(rh[2:4]))
		if hlen < 4 || off+int64(hlen) > size {
			return 0, nil, fmt.Errorf("lim: invalid record length %d at offset %d", hlen, off)
		}

		switch sig {
		case limSigDir:
			buf := make([]byte, hlen)
			if _, err := r.ReadAt(buf, off); err != nil {
				return 0, nil, err
			}
			off += int64(hlen)
			rawDir := buf[4:]
			if nul := bytes.IndexByte(rawDir, 0); nul >= 0 {
				rawDir = rawDir[:nul]
			}
			curDir = strings.Trim(strings.ReplaceAll(strings.TrimSpace(string(rawDir)), "\\", "/"), "/")
			if curDir != "" {
				members = append(members, limMember{name: curDir, isDir: true})
			}

		case limSigFile:
			if hlen < 26 {
				return 0, nil, fmt.Errorf("lim: file header too short (%d bytes) at offset %d", hlen, off)
			}
			buf := make([]byte, hlen)
			if _, err := r.ReadAt(buf, off); err != nil {
				return 0, nil, err
			}
			off += int64(hlen)

			dosTime := binary.LittleEndian.Uint16(buf[6:8])
			dosDate := binary.LittleEndian.Uint16(buf[8:10])
			attr := binary.LittleEndian.Uint16(buf[10:12])
			method := buf[12]
			origSize := binary.LittleEndian.Uint32(buf[13:17])
			compSize := binary.LittleEndian.Uint32(buf[17:21])
			wantCRC := binary.LittleEndian.Uint32(buf[21:25])

			rawName := buf[25:]
			if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
				rawName = rawName[:nul]
			}
			name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(rawName)), "\\", "/"), "/")
			if name == "" {
				return 0, nil, fmt.Errorf("lim: empty filename at offset %d", off)
			}
			if curDir != "" {
				name = strings.TrimRight(curDir, "/") + "/" + name
			}

			dataOff := off
			nextOff := dataOff + int64(compSize)
			if nextOff > size {
				return 0, nil, fmt.Errorf("lim: member %q data exceeds archive bounds (%d > %d)", name, nextOff, size)
			}
			members = append(members, limMember{
				name:     name,
				method:   method,
				origSize: origSize,
				compSize: compSize,
				modTime:  archtime.FromDOSParts(dosDate, dosTime),
				attr:     attr,
				crc32:    wantCRC,
				dataOff:  dataOff,
				isDir:    (attr&0x10) != 0 && origSize == 0 && compSize == 0,
			})
			off = nextOff

		case limSigEOF:
			off += int64(hlen)
			sawEOF = true
			return ver, members, nil

		default:
			return 0, nil, fmt.Errorf("lim: unknown record signature 0x%04X at offset %d", sig, off)
		}
	}

	if !sawEOF {
		return 0, nil, fmt.Errorf("lim: missing end-of-archive marker")
	}
	return ver, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < limArchiveHeaderSize+5 {
		return format.ProbeResult{}
	}
	var head [3]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(head[:], limMagic[:]) {
		return format.ProbeResult{}
	}
	ver, _, err := parseLIM(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("LIMIT v%d.%d", ver>>4, ver&0x0F),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseLIM(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		if m.isDir {
			out = append(out, format.Entry{Name: m.name, IsDir: true})
			continue
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         m.methodName(),
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return out, nil
}

// limTree decodes LIMIT's reversed-canonical MSB-first Huffman trees, where
// code prefixes are allocated starting at 0 from longest lengths (16 down to 1)
// and descending symbol indices (N-1 down to 0), matching LIMIT.EXE @ 0x5EAC.
type limTree struct {
	maxBits   int
	count     [17]int
	minCode   [17]int
	maxCode   [17]int
	valOffset [17]int
	symbols   []int
}

func buildLIMTree(lengths []uint8) (*limTree, error) {
	t := &limTree{}
	total := 0
	for _, l := range lengths {
		if l > 16 {
			return nil, fmt.Errorf("lim: invalid Huffman code length %d", l)
		}
		if l > 0 {
			t.count[l]++
			if int(l) > t.maxBits {
				t.maxBits = int(l)
			}
			total++
		}
	}
	if total == 0 {
		return t, nil
	}

	// Assign canonical codes in reverse order: L = maxBits down to 1, sym = N-1 down to 0.
	// In 16-bit prefix space, starting at prefix = 0: each symbol of length L consumes
	// width = 1 << (16 - L), so its L-bit code is prefix >> (16 - L).
	t.symbols = make([]int, 0, total)
	prefix := 0
	for bits := t.maxBits; bits >= 1; bits-- {
		cnt := t.count[bits]
		if cnt == 0 {
			continue
		}
		shift := 16 - bits
		startCode := prefix >> shift
		t.minCode[bits] = startCode
		t.maxCode[bits] = startCode + cnt - 1
		t.valOffset[bits] = len(t.symbols) - startCode
		for sym := len(lengths) - 1; sym >= 0; sym-- {
			if int(lengths[sym]) == bits {
				t.symbols = append(t.symbols, sym)
			}
		}
		prefix += cnt << shift
		if prefix > 0x10000 {
			return nil, errors.New("lim: oversubscribed Huffman tree")
		}
	}
	return t, nil
}

func (t *limTree) decode(br *bitreader.MSBReader) (int, error) {
	if t.maxBits == 0 {
		return 0, errors.New("lim: decode from empty Huffman tree")
	}
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		b, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if t.count[bits] > 0 && code >= t.minCode[bits] && code <= t.maxCode[bits] {
			return t.symbols[code+t.valOffset[bits]], nil
		}
	}
	return 0, errors.New("lim: invalid Huffman code")
}

// readLIMCodeLen decodes LIMIT's variable-length code-length prefix code
// (LIMIT.EXE @ 0x657C..0x65C3).
func readLIMCodeLen(br *bitreader.MSBReader) (uint8, error) {
	v, err := br.ReadBits(2)
	if err != nil {
		return 0, err
	}
	if v == 1 {
		return 3, nil
	}
	b, err := br.ReadBit()
	if err != nil {
		return 0, err
	}
	v = (v << 1) | b
	if v == 1 {
		return 2, nil
	}
	if v != 7 {
		return uint8(v), nil
	}
	bl := uint8(7)
	for {
		bl++
		bit, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		if bit != 0 {
			break
		}
		if bl > 20 {
			return 0, errors.New("lim: runaway unary code length")
		}
	}
	al := bl - 1
	if al == 13 {
		return 1, nil
	}
	if al > 13 {
		al--
	}
	return al, nil
}

// decodeLIMLZ decompresses LIMIT Method 1 (32 KiB sliding window + auxiliary
// 32 KiB match-length prediction table + reversed-canonical Huffman).
func decodeLIMLZ(src []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}

	br := bitreader.NewMSB(bytes.NewReader(src))
	var ring [limWinSize]byte
	var predLen [limWinSize]byte
	di := 0

	out := make([]byte, 0, initCap)
	flush := func(n int) {
		if n <= 0 {
			return
		}
		rem := int(origSize) - len(out)
		if n > rem {
			n = rem
		}
		out = append(out, ring[:n]...)
	}

	for {
		blkRaw, err := br.ReadBits(14)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		blockSize := int(blkRaw)
		if blockSize == 0 {
			break
		}

		// 1. Read meta-tree lengths (20 symbols).
		var metaLens [20]uint8
		startRaw, err := br.ReadBits(3)
		if err != nil {
			return nil, err
		}
		cntRaw, err := br.ReadBits(4)
		if err != nil {
			return nil, err
		}
		m0, err := readLIMCodeLen(br)
		if err != nil {
			return nil, err
		}
		metaLens[0] = m0
		start := int(startRaw)
		cnt := int(cntRaw)
		for i := 0; i < cnt; i++ {
			idx := 1 + start + i
			if idx >= 20 {
				return nil, fmt.Errorf("lim: meta-tree index %d out of range", idx)
			}
			l, err := readLIMCodeLen(br)
			if err != nil {
				return nil, err
			}
			metaLens[idx] = l
		}
		for idx := 17; idx < 20; idx++ {
			l, err := readLIMCodeLen(br)
			if err != nil {
				return nil, err
			}
			metaLens[idx] = l
		}
		metaTree, err := buildLIMTree(metaLens[:])
		if err != nil {
			return nil, err
		}

		// 2. Read literal/length tree (297 symbols).
		var litLens [297]uint8
		for i := 0; i < len(litLens); {
			sym, err := metaTree.decode(br)
			if err != nil {
				return nil, err
			}
			if sym <= 16 {
				litLens[i] = uint8(sym)
				i++
				continue
			}
			if i == 0 {
				return nil, errors.New("lim: repeat code at start of literal lengths")
			}
			var extBits, baseRep int
			switch sym {
			case 17:
				extBits, baseRep = 2, 3
			case 18:
				extBits, baseRep = 4, 7
			case 19:
				extBits, baseRep = 7, 23
			default:
				return nil, fmt.Errorf("lim: invalid meta symbol %d", sym)
			}
			ext, err := br.ReadBits(extBits)
			if err != nil {
				return nil, err
			}
			rep := baseRep + int(ext)
			if i+rep > len(litLens) {
				return nil, errors.New("lim: literal length table overflow")
			}
			prev := litLens[i-1]
			for k := 0; k < rep; k++ {
				litLens[i] = prev
				i++
			}
		}
		litTree, err := buildLIMTree(litLens[:])
		if err != nil {
			return nil, err
		}

		// 3. Read distance tree (29 symbols).
		var distLens [29]uint8
		useDefault, err := br.ReadBit()
		if err != nil {
			return nil, err
		}
		if useDefault != 0 {
			distLens = limDefaultDistLens
		} else {
			nDistRaw, err := br.ReadBits(5)
			if err != nil {
				return nil, err
			}
			nDist := int(nDistRaw)
			if nDist > len(distLens) {
				return nil, fmt.Errorf("lim: distance symbol count %d exceeds 29", nDist)
			}
			for i := 0; i < nDist; i++ {
				flag, err := br.ReadBit()
				if err != nil {
					return nil, err
				}
				if flag == 0 {
					b, err := br.ReadBit()
					if err != nil {
						return nil, err
					}
					distLens[i] = uint8(4 + b)
				} else {
					v, err := readLIMCodeLen(br)
					if err != nil {
						return nil, err
					}
					if v >= 4 {
						v += 2
					}
					distLens[i] = v
				}
			}
		}
		distTree, err := buildLIMTree(distLens[:])
		if err != nil {
			return nil, err
		}

		// 4. Decode blockSize tokens (LIMIT.EXE @ 0x6397..0x64DB).
		for tok := 0; tok < blockSize; tok++ {
			sym, err := litTree.decode(br)
			if err != nil {
				return nil, err
			}
			if sym < 256 {
				predLen[di] = 0
				ring[di] = byte(sym)
				di = (di + 1) & limWinMask
				if di == 0 {
					flush(limWinSize)
				}
				continue
			}

			var rawLen byte
			var dist int
			code := sym - 256
			if code < 13 {
				// Inline short-distance length-3 match.
				dist = int(limShortDistBase[code])
				if code >= 2 {
					ext, err := br.ReadBits(code - 1)
					if err != nil {
						return nil, err
					}
					dist += int(ext)
				}
				rawLen = 3
			} else {
				lIdx := code - 13
				if lIdx >= len(limLenBase) {
					return nil, fmt.Errorf("lim: invalid length symbol %d", sym)
				}
				bl := limLenBase[lIdx]
				if limLenExt[lIdx] != 0 {
					ext, err := br.ReadBits(int(limLenExt[lIdx]))
					if err != nil {
						return nil, err
					}
					bl += byte(ext)
				}
				rawLen = bl

				dSym, err := distTree.decode(br)
				if err != nil {
					return nil, err
				}
				dist = int(limDistBase[dSym])
				if limDistExt[dSym] != 0 {
					ext, err := br.ReadBits(int(limDistExt[dSym]))
					if err != nil {
						return nil, err
					}
					dist += int(ext)
				}
			}

			// Compute source offset and apply match-length prediction (0x6445..0x649A).
			srcPos := (di - dist - 1) & limWinMask
			sum := uint16(rawLen) + uint16(predLen[srcPos])
			var matchLen int
			if sum >= 256 {
				matchLen = int(byte(sum) - 0xFC)
			} else {
				matchLen = int(sum)
			}

			// Zero predLen over destination range [di .. di+matchLen-1].
			pdi := di
			for k := 0; k < matchLen; k++ {
				predLen[pdi] = 0
				pdi = (pdi + 1) & limWinMask
			}
			// Populate countdown predictions at [srcPos .. srcPos+matchLen-4].
			if matchLen > 3 {
				psi := srcPos
				for cl := matchLen - 3; cl > 0; cl-- {
					predLen[psi] = byte(cl)
					psi = (psi + 1) & limWinMask
				}
			}
			// Copy matchLen bytes from ring[srcPos..] to ring[di..].
			si := srcPos
			for k := 0; k < matchLen; k++ {
				ring[di] = ring[si]
				si = (si + 1) & limWinMask
				di = (di + 1) & limWinMask
				if di == 0 {
					flush(limWinSize)
				}
			}
		}
	}

	if di > 0 {
		flush(di)
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	_, members, err := parseLIM(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{Name: m.name, IsDir: true}, nil); err != nil {
				return err
			}
			continue
		}

		raw := make([]byte, m.compSize)
		if m.compSize > 0 {
			if _, err := r.ReadAt(raw, m.dataOff); err != nil {
				return fmt.Errorf("lim: read %s: %w", m.name, err)
			}
		}

		var data []byte
		switch m.method {
		case limMethodStore:
			if m.compSize != m.origSize {
				return fmt.Errorf("lim: stored member %q size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			data = raw
		case limMethodLZ:
			data, err = decodeLIMLZ(raw, m.origSize)
			if err != nil {
				return fmt.Errorf("lim: decode %s: %w", m.name, err)
			}
		default:
			return fmt.Errorf("lim: unsupported method %d for %q", m.method, m.name)
		}

		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("lim: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}
		if gotCRC := crc32.ChecksumIEEE(data); gotCRC != m.crc32 {
			return fmt.Errorf("lim: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         m.methodName(),
			CRC:            m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

package uc

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"sync"
)

// UltraCompressor II ("Ultra") LZ77 + dynamic canonical Huffman + delta filter
// decompression engine, based on the UC2 format specification and unuc2 reference.

//go:embed super.bin
var supermasterCompressed []byte

var (
	supermasterOnce sync.Once
	supermasterData []byte
	supermasterErr  error

	errCorrupt   = errors.New("uc: corrupt or damaged archive data")
	errTruncated = errors.New("uc: truncated archive stream")
)

const (
	superMasterID = 0
	noMasterID    = 1
	firstMasterID = 2

	maxCodeBits   = 13
	lookupSize    = 1 << maxCodeBits
	numByteSym    = 256
	numDistSym    = 60
	numLenSym     = 28
	numSymbols    = numByteSym + numDistSym + numLenSym
	numLoAsciiSym = 28
	numHiByteSym  = 128

	numDeltaCodes = maxCodeBits + 1
	numLenCodes   = numDeltaCodes + 1
	repeatCode    = maxCodeBits + 1
	minRepeat     = 6

	eobMark = 125*512 + 1 // 64001
)

// vval maps (prevCodeLen, deltaCode) -> newCodeLen.
var vval = [numDeltaCodes][numDeltaCodes]byte{
	{0, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
	{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 0},
	{2, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 0},
	{3, 2, 4, 1, 5, 6, 7, 8, 9, 10, 11, 12, 13, 0},
	{4, 3, 5, 2, 6, 1, 7, 8, 9, 10, 11, 12, 13, 0},
	{5, 4, 6, 3, 7, 2, 8, 1, 9, 10, 11, 12, 13, 0},
	{6, 5, 7, 4, 8, 3, 9, 2, 10, 1, 11, 12, 13, 0},
	{7, 6, 8, 5, 9, 4, 10, 3, 11, 2, 12, 1, 13, 0},
	{8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 0, 1},
	{9, 8, 10, 7, 11, 6, 12, 5, 13, 4, 0, 3, 2, 1},
	{10, 9, 11, 8, 12, 7, 13, 6, 0, 5, 4, 3, 2, 1},
	{11, 10, 12, 9, 13, 8, 0, 7, 6, 5, 4, 3, 2, 1},
	{12, 11, 13, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1},
	{13, 12, 0, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
}

var defaultLengthRLE = [...]byte{
	10, 9, 1, 7, 1, 9, 1, 7, 19, 9, 1, 7, 13, 8, 1, 7,
	11, 8, 1, 7, 33, 8, 1, 7, 35, 8, 128, 10, 16, 6, 12, 7,
	6, 8, 10, 9, 16, 10, 9, 4, 9, 5, 10, 6, 0,
}

var htRLE = [4][]uint16{
	{0x009, 0x202, 0x1, 0x202, 0x12, 0x260, 0x80, 0x258},
	{0x280, 0x80, 0x258},
	{0x009, 0x202, 0x1, 0x202, 0x12, 0x338},
	{0x358},
}

func dCode(v, b uint32) uint32 { return (b << 20) | (1 << 16) | v }
func lCode(v, b uint32) uint32 { return (b << 20) | v }

var dCodes = [numDistSym]uint32{
	dCode(1, 0), dCode(2, 0), dCode(3, 0), dCode(4, 0), dCode(5, 0), dCode(6, 0), dCode(7, 0), dCode(8, 0),
	dCode(9, 0), dCode(10, 0), dCode(11, 0), dCode(12, 0), dCode(13, 0), dCode(14, 0), dCode(15, 0), dCode(16, 4),
	dCode(32, 4), dCode(48, 4), dCode(64, 4), dCode(80, 4), dCode(96, 4), dCode(112, 4), dCode(128, 4), dCode(144, 4),
	dCode(160, 4), dCode(176, 4), dCode(192, 4), dCode(208, 4), dCode(224, 4), dCode(240, 4), dCode(256, 8), dCode(512, 8),
	dCode(768, 8), dCode(1024, 8), dCode(1280, 8), dCode(1536, 8), dCode(1792, 8), dCode(2048, 8), dCode(2304, 8), dCode(2560, 8),
	dCode(2816, 8), dCode(3072, 8), dCode(3328, 8), dCode(3584, 8), dCode(3840, 8), dCode(4096, 12), dCode(8192, 12), dCode(12288, 12),
	dCode(16384, 12), dCode(20480, 12), dCode(24576, 12), dCode(28672, 12), dCode(32768, 12), dCode(36864, 12), dCode(40960, 12), dCode(45056, 12),
	dCode(49152, 12), dCode(53248, 12), dCode(57344, 12), dCode(61440, 12),
}

var lCodes = [numLenSym]uint32{
	lCode(3, 0), lCode(4, 0), lCode(5, 0), lCode(6, 0), lCode(7, 0), lCode(8, 0), lCode(9, 0), lCode(10, 0),
	lCode(11, 1), lCode(13, 1), lCode(15, 1), lCode(17, 1), lCode(19, 1), lCode(21, 1), lCode(23, 1), lCode(25, 1),
	lCode(27, 3), lCode(35, 3), lCode(43, 3), lCode(51, 3), lCode(59, 3), lCode(67, 3), lCode(75, 3), lCode(83, 3),
	lCode(91, 6), lCode(155, 9), lCode(667, 11), lCode(2715, 15),
}

func fillDefaultLengths(dst *[numSymbols]byte) {
	pos := 0
	for i := 0; defaultLengthRLE[i] != 0; i += 2 {
		n := int(defaultLengthRLE[i])
		v := defaultLengthRLE[i+1]
		for k := 0; k < n; k++ {
			dst[pos] = v
			pos++
		}
	}
}

// bitReader reads 16-bit little-endian words into a 32-bit MSB-first shift register.
type bitReader struct {
	rd       io.Reader
	bits     uint32
	haveBits uint
	head     int
	tail     int
	buf      [4096]byte
}

func (br *bitReader) feed(n uint) error {
	if br.haveBits >= n {
		return nil
	}
	have := br.tail - br.head
	if have <= 1 {
		if have == 1 {
			br.buf[0] = br.buf[br.tail-1]
		}
		br.head = 0
		br.tail = have
		for br.tail < 2 {
			nr, err := br.rd.Read(br.buf[br.tail:])
			br.tail += nr
			if err != nil {
				if err == io.EOF && br.tail > 0 {
					// Odd trailing byte at EOF: pad the upper byte of the 16-bit word with 0.
					if br.tail == 1 {
						br.buf[1] = 0
						br.tail = 2
					}
					break
				}
				if br.tail == 0 {
					return errTruncated
				}
				return err
			}
			if nr == 0 {
				return errTruncated
			}
		}
	}
	word := uint32(br.buf[br.head]) | (uint32(br.buf[br.head+1]) << 8)
	br.head += 2
	br.bits = (br.bits << 16) | word
	br.haveBits += 16
	return nil
}

func (br *bitReader) peek(n uint) (uint32, error) {
	if err := br.feed(n); err != nil {
		return 0, err
	}
	return (br.bits >> (br.haveBits - n)) & ((1 << n) - 1), nil
}

func (br *bitReader) skip(n uint) {
	br.haveBits -= n
}

func (br *bitReader) get(n uint) (uint32, error) {
	v, err := br.peek(n)
	if err != nil {
		return 0, err
	}
	br.skip(n)
	return v, nil
}

// ucCsum implements UC2's 16-bit XOR word checksum initialized to 0xA55A.
type ucCsum struct {
	value uint32
}

func newUCCsum() ucCsum {
	return ucCsum{value: 0xA55A}
}

func (cs *ucCsum) update(p []byte) {
	if len(p) == 0 {
		return
	}
	v := cs.value
	i := 0
	if v > 0xffff {
		v ^= uint32(p[0]) << 8
		i++
	}
	for i+1 < len(p) {
		v ^= uint32(p[i]) | (uint32(p[i+1]) << 8)
		i += 2
	}
	v &= 0xffff
	if i < len(p) {
		v ^= uint32(p[i]) | 0x10000
	}
	cs.value = v
}

func (cs *ucCsum) sum() uint16 {
	return uint16(cs.value)
}

type deltaState struct {
	size  byte
	index byte
	val   [8]byte
}

func newDeltaState(size byte) deltaState {
	return deltaState{size: size}
}

func (ds *deltaState) apply(p []byte) {
	for i, v := range p {
		p[i] = v - ds.val[ds.index]
		ds.val[ds.index] = v
		ds.index++
		if ds.index == ds.size {
			ds.index = 0
		}
	}
}

func (ds *deltaState) revert(dst, src []byte) {
	for i, s := range src {
		v := s + ds.val[ds.index]
		ds.val[ds.index] = v
		dst[i] = v
		ds.index++
		if ds.index == ds.size {
			ds.index = 0
		}
	}
}

func huffDecode(table *[lookupSize]uint32, br *bitReader) (uint32, error) {
	b, err := br.peek(maxCodeBits)
	if err != nil {
		return 0, err
	}
	c := table[b]
	br.skip(uint(c >> 24))
	return c & 0xffffff, nil
}

func htMakeTree(table *[lookupSize]uint32, lengths []byte, nlit, ncodes int, codes []uint32) error {
	nsym := nlit + ncodes
	p := 0
	for l := 1; l <= maxCodeBits; l++ {
		for i := 0; i < nsym; i++ {
			if int(lengths[i]) == l {
				n := 1 << uint(maxCodeBits-l)
				if p+n > lookupSize {
					return errCorrupt
				}
				var c uint32
				if i < nlit {
					c = uint32(i)
				} else {
					c = codes[i-nlit]
				}
				c |= uint32(l) << 24
				for k := 0; k < n; k++ {
					table[p] = c
					p++
				}
			}
		}
	}
	for p < lookupSize {
		table[p] = 1 << 24
		p++
	}
	return nil
}

func htDecode(lengths *[numSymbols]byte, symPrev *[numSymbols]byte, br *bitReader, tmp *[lookupSize]uint32) error {
	t, err := br.get(1)
	if err != nil {
		return err
	}
	if t == 0 {
		fillDefaultLengths(symPrev)
		fillDefaultLengths(lengths)
		return nil
	}

	mode, err := br.get(2)
	if err != nil {
		return err
	}

	var tlengths [numLenCodes]byte
	for i := 0; i < numLenCodes; i++ {
		b, err := br.get(3)
		if err != nil {
			return err
		}
		tlengths[i] = byte(b)
	}
	if err := htMakeTree(tmp, tlengths[:], numLenCodes, 0, nil); err != nil {
		return err
	}

	var stream [numSymbols]byte
	symEnd := numSymbols - numLoAsciiSym - numHiByteSym
	if mode&1 != 0 {
		symEnd += numLoAsciiSym
	}
	if mode&2 != 0 {
		symEnd += numHiByteSym
	}

	symPos := 0
	var val byte
	for symPos < symEnd {
		c, err := huffDecode(tmp, br)
		if err != nil {
			return err
		}
		if c == repeatCode {
			c2, err := huffDecode(tmp, br)
			if err != nil {
				return err
			}
			n := int(c2) + minRepeat - 1
			if n <= 0 || symPos+n > symEnd {
				return errCorrupt
			}
			for k := 0; k < n; k++ {
				stream[symPos] = val
				symPos++
			}
		} else {
			if c >= numDeltaCodes {
				return errCorrupt
			}
			val = byte(c)
			stream[symPos] = val
			symPos++
		}
	}

	rle := htRLE[mode]
	i := 0
	sp := 0
	for _, v := range rle {
		e := i + int(v&0x1ff)
		if e > numSymbols {
			return errCorrupt
		}
		for i < e {
			if v&0x200 != 0 {
				if sp >= symEnd {
					return errCorrupt
				}
				prev := symPrev[i]
				dc := stream[sp]
				sp++
				if prev >= numDeltaCodes || dc >= numDeltaCodes {
					return errCorrupt
				}
				lengths[i] = vval[prev][dc]
			} else {
				lengths[i] = 0
			}
			i++
		}
	}
	if i != numSymbols || sp != symEnd {
		return errCorrupt
	}
	copy(symPrev[:], lengths[:])
	return nil
}

type ultraDecoder struct {
	br      bitReader
	symPrev [numSymbols]byte
	bdTable [lookupSize]uint32
	lTable  [lookupSize]uint32

	head  uint16
	tail  uint16
	limit uint32
	csum  ucCsum
	data  [65536]byte
}

func (u *ultraDecoder) cbufHave() uint32 {
	return uint32(uint16(u.tail - u.head))
}

func (u *ultraDecoder) cbufSpace() uint32 {
	return uint32(len(u.data)) - u.cbufHave() - 1
}

func (u *ultraDecoder) flush(w io.Writer, ds *deltaState, dbuf []byte) error {
	for {
		n := u.cbufHave()
		if n == 0 {
			return nil
		}
		untilWrap := 65536 - uint32(u.head)
		if n > untilWrap {
			n = untilWrap
		}
		if u.limit < n {
			n = u.limit
		}
		if n == 0 {
			// Discard any excess over limit cleanly while stopping output.
			break
		}
		src := u.data[u.head : uint32(u.head)+n]
		u.csum.update(src)
		outSlice := src
		if dbuf != nil {
			ds.revert(dbuf[:n], src)
			outSlice = dbuf[:n]
		}
		if _, err := w.Write(outSlice); err != nil {
			return err
		}
		u.head += uint16(n)
		u.limit -= n
		if u.limit == 0 {
			break
		}
	}
	return nil
}

func (u *ultraDecoder) decodeHT() (bool, error) {
	flag, err := u.br.get(1)
	if err != nil {
		return false, err
	}
	if flag == 0 {
		return false, nil
	}
	var lengths [numSymbols]byte
	if err := htDecode(&lengths, &u.symPrev, &u.br, &u.bdTable); err != nil {
		return false, err
	}
	if err := htMakeTree(&u.bdTable, lengths[:numByteSym+numDistSym], numByteSym, numDistSym, dCodes[:]); err != nil {
		return false, err
	}
	if err := htMakeTree(&u.lTable, lengths[numByteSym+numDistSym:], 0, numLenSym, lCodes[:]); err != nil {
		return false, err
	}
	return true, nil
}

func (u *ultraDecoder) decompressBlock() (more bool, err error) {
	for u.cbufSpace() >= 35482 {
		c, err := huffDecode(&u.bdTable, &u.br)
		if err != nil {
			return false, err
		}
		if (c & (1 << 16)) == 0 {
			u.data[u.tail] = byte(c)
			u.tail++
			continue
		}

		dist := c & 0xffff
		eb := (c >> 20) & 0xf
		if eb > 0 {
			extra, err := u.br.get(uint(eb))
			if err != nil {
				return false, err
			}
			dist += extra
		}

		lc, err := huffDecode(&u.lTable, &u.br)
		if err != nil {
			return false, err
		}
		if dist == eobMark {
			return false, nil
		}

		length := lc & 0xffff
		leb := (lc >> 20) & 0xf
		if leb > 0 {
			extra, err := u.br.get(uint(leb))
			if err != nil {
				return false, err
			}
			length += extra
		}
		if length == 0 || length > u.cbufSpace() {
			return false, errCorrupt
		}
		d16 := uint16(dist)
		for k := uint32(0); k < length; k++ {
			u.data[u.tail] = u.data[u.tail-d16]
			u.tail++
		}
	}
	return true, nil
}

func deltaForMethod(method uint16) (byte, error) {
	switch {
	case method >= 1 && method <= 9:
		return 0, nil
	case method >= 21 && method <= 29:
		return 1, nil
	case method >= 30 && method <= 39:
		return byte(method - 29), nil
	case method >= 40 && method <= 49:
		return byte(method - 39), nil
	case method == 80:
		return 0, fmt.Errorf("uc: turbo compression (method 80) is not supported")
	default:
		return 0, fmt.Errorf("uc: unsupported compression method %d", method)
	}
}

func getSupermaster() ([]byte, error) {
	supermasterOnce.Do(func() {
		var buf bytes.Buffer
		buf.Grow(49152)
		csum, err := decompressUltra(4, noMasterID, nil, bytes.NewReader(supermasterCompressed), &buf, 49152)
		if err != nil {
			supermasterErr = fmt.Errorf("uc: failed to initialize supermaster: %w", err)
			return
		}
		if buf.Len() != 49152 || csum != 0x1E55 {
			supermasterErr = fmt.Errorf("uc: supermaster integrity check failed (len=%d csum=%04X)", buf.Len(), csum)
			return
		}
		supermasterData = buf.Bytes()
	})
	return supermasterData, supermasterErr
}

// decompressUltra decompresses a single UC2 Ultra stream into w, returning the UC2 16-bit checksum.
// masterData is nil when masterID == noMasterID or superMasterID (auto-loaded).
func decompressUltra(method uint16, masterID uint32, masterData []byte, r io.Reader, w io.Writer, limit uint32) (uint16, error) {
	delta, err := deltaForMethod(method)
	if err != nil {
		return 0, err
	}

	u := &ultraDecoder{
		br:    bitReader{rd: r},
		limit: limit,
		csum:  newUCCsum(),
	}

	var initLen int
	switch masterID {
	case superMasterID:
		sm, err := getSupermaster()
		if err != nil {
			return 0, err
		}
		initLen = copy(u.data[:], sm)
	case noMasterID:
		initLen = 512
	default:
		if len(masterData) > 65535 {
			return 0, errCorrupt
		}
		initLen = copy(u.data[:], masterData)
	}
	u.head = uint16(initLen)
	u.tail = uint16(initLen)

	var ds deltaState
	var dbuf []byte
	if delta > 0 {
		if delta > 8 {
			return 0, errCorrupt
		}
		if masterID != superMasterID {
			ds = newDeltaState(delta)
			ds.apply(u.data[:initLen])
		}
		dbuf = make([]byte, len(u.data))
		ds = newDeltaState(delta)
	}

	fillDefaultLengths(&u.symPrev)

	for {
		hasBlock, err := u.decodeHT()
		if err != nil {
			if errors.Is(err, errTruncated) {
				break
			}
			return 0, err
		}
		if !hasBlock {
			break
		}
		for {
			more, derr := u.decompressBlock()
			if ferr := u.flush(w, &ds, dbuf); ferr != nil {
				return 0, ferr
			}
			if derr != nil {
				if errors.Is(derr, errTruncated) {
					return u.csum.sum(), nil
				}
				return 0, derr
			}
			if !more {
				break
			}
		}
	}

	return u.csum.sum(), nil
}

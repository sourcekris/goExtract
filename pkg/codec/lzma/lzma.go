// Package lzma implements pure-Go decoders for LZMA1 (LZMA-Alone and raw
// streams), LZMA2 chunked streams, and XZ (.xz) containers with Delta and
// x86 BCJ filters and CRC32 / CRC64-ECMA / SHA-256 integrity verification.
package lzma

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	probInit        uint16 = 1024
	numStates              = 12
	numPosBitsMax          = 4
	numPosStatesMax        = 1 << numPosBitsMax
	numLenToPos            = 4
	minMatchLen            = 2
	maxDictCap             = 64 << 20 // 64 MiB safety cap on upfront dict buffer allocation
)

// Properties holds the LZMA1 model parameters (lc, lp, pb).
type Properties struct {
	LC int // literal context bits (0..8)
	LP int // literal pos bits (0..4)
	PB int // pos bits (0..4)
}

// ParseProperties decodes a single LZMA1 property byte (0..224).
func ParseProperties(b byte) (Properties, error) {
	if b >= 9*5*5 {
		return Properties{}, fmt.Errorf("lzma: invalid properties byte 0x%02x", b)
	}
	lc := int(b % 9)
	rem := int(b / 9)
	lp := rem % 5
	pb := rem / 5
	return Properties{LC: lc, LP: lp, PB: pb}, nil
}

// rangeDecoder implements the LZMA binary arithmetic range decoder.
type rangeDecoder struct {
	r    io.ByteReader
	rng  uint32
	code uint32
}

type byteReaderWrapper struct {
	r   io.Reader
	buf [1]byte
}

func (b *byteReaderWrapper) ReadByte() (byte, error) {
	n, err := b.r.Read(b.buf[:])
	if n == 1 {
		return b.buf[0], nil
	}
	if err == nil {
		return 0, io.EOF
	}
	return 0, err
}

func toByteReader(r io.Reader) io.ByteReader {
	if br, ok := r.(io.ByteReader); ok {
		return br
	}
	return &byteReaderWrapper{r: r}
}

func (rd *rangeDecoder) init(r io.Reader) error {
	rd.r = toByteReader(r)
	b0, err := rd.r.ReadByte()
	if err != nil {
		return fmt.Errorf("lzma: range init: %w", err)
	}
	if b0 != 0 {
		return fmt.Errorf("lzma: invalid range coder leading byte 0x%02x", b0)
	}
	var code uint32
	for i := 0; i < 4; i++ {
		b, err := rd.r.ReadByte()
		if err != nil {
			return fmt.Errorf("lzma: range init: %w", err)
		}
		code = (code << 8) | uint32(b)
	}
	rd.rng = 0xFFFFFFFF
	rd.code = code
	return nil
}

func (rd *rangeDecoder) normalize() error {
	if rd.rng < 0x01000000 {
		b, err := rd.r.ReadByte()
		if err != nil {
			return err
		}
		rd.rng <<= 8
		rd.code = (rd.code << 8) | uint32(b)
	}
	return nil
}

func (rd *rangeDecoder) decodeBit(prob *uint16) (uint32, error) {
	bound := (rd.rng >> 11) * uint32(*prob)
	if rd.code < bound {
		rd.rng = bound
		*prob += (2048 - *prob) >> 5
		if err := rd.normalize(); err != nil {
			return 0, err
		}
		return 0, nil
	}
	rd.rng -= bound
	rd.code -= bound
	*prob -= *prob >> 5
	if err := rd.normalize(); err != nil {
		return 1, err
	}
	return 1, nil
}

func (rd *rangeDecoder) decodeDirectBits(numBits int) (uint32, error) {
	var res uint32
	for i := 0; i < numBits; i++ {
		rd.rng >>= 1
		t := (rd.code - rd.rng) >> 31
		rd.code -= rd.rng & (t - 1)
		res = (res << 1) | (1 - t)
		if err := rd.normalize(); err != nil {
			return 0, err
		}
	}
	return res, nil
}

func (rd *rangeDecoder) decodeBitTree(probs []uint16, numBits int) (uint32, error) {
	m := uint32(1)
	for i := 0; i < numBits; i++ {
		bit, err := rd.decodeBit(&probs[m])
		if err != nil {
			return 0, err
		}
		m = (m << 1) | bit
	}
	return m - (uint32(1) << uint(numBits)), nil
}

func (rd *rangeDecoder) decodeReverseBitTree(probs []uint16, numBits int) (uint32, error) {
	m := uint32(1)
	var sym uint32
	for i := 0; i < numBits; i++ {
		bit, err := rd.decodeBit(&probs[m])
		if err != nil {
			return 0, err
		}
		m = (m << 1) | bit
		sym |= bit << uint(i)
	}
	return sym, nil
}

type lenDecoder struct {
	choice  uint16
	choice2 uint16
	low     [numPosStatesMax][8]uint16
	mid     [numPosStatesMax][8]uint16
	high    [256]uint16
}

func (ld *lenDecoder) reset() {
	ld.choice = probInit
	ld.choice2 = probInit
	for i := range ld.low {
		for j := range ld.low[i] {
			ld.low[i][j] = probInit
			ld.mid[i][j] = probInit
		}
	}
	for i := range ld.high {
		ld.high[i] = probInit
	}
}

func (ld *lenDecoder) decode(rd *rangeDecoder, posState uint32) (uint32, error) {
	b, err := rd.decodeBit(&ld.choice)
	if err != nil {
		return 0, err
	}
	if b == 0 {
		return rd.decodeBitTree(ld.low[posState][:], 3)
	}
	b, err = rd.decodeBit(&ld.choice2)
	if err != nil {
		return 0, err
	}
	if b == 0 {
		v, err := rd.decodeBitTree(ld.mid[posState][:], 3)
		return 8 + v, err
	}
	v, err := rd.decodeBitTree(ld.high[:], 8)
	return 16 + v, err
}

// dictionary is the sliding window output buffer shared between LZMA1 and LZMA2.
type dictionary struct {
	buf   []byte
	pos   int
	full  bool
	total uint64
}

func newDictionary(size int) *dictionary {
	if size < 4096 {
		size = 4096
	}
	if size > maxDictCap {
		size = maxDictCap
	}
	return &dictionary{buf: make([]byte, size)}
}

func (d *dictionary) reset() {
	d.pos = 0
	d.full = false
	d.total = 0
}

func (d *dictionary) putByte(b byte) {
	d.buf[d.pos] = b
	d.pos++
	if d.pos == len(d.buf) {
		d.pos = 0
		d.full = true
	}
	d.total++
}

func (d *dictionary) getByte(dist uint32) (byte, error) {
	if uint64(dist) >= d.total || int(dist) >= len(d.buf) {
		return 0, fmt.Errorf("lzma: match distance %d out of range (written=%d, dict=%d)", dist, d.total, len(d.buf))
	}
	idx := d.pos - int(dist) - 1
	if idx < 0 {
		idx += len(d.buf)
	}
	return d.buf[idx], nil
}

// decoderState holds the full LZMA1 probability model and state machine.
type decoderState struct {
	props Properties
	dict  *dictionary

	state int
	rep0  uint32
	rep1  uint32
	rep2  uint32
	rep3  uint32

	isMatch    [numStates << numPosBitsMax]uint16
	isRep      [numStates]uint16
	isRepG0    [numStates]uint16
	isRepG1    [numStates]uint16
	isRepG2    [numStates]uint16
	isRep0Long [numStates << numPosBitsMax]uint16

	posSlot [numLenToPos][64]uint16
	specPos [115]uint16
	align   [16]uint16

	matchLen lenDecoder
	repLen   lenDecoder
	litProbs []uint16
}

func newDecoderState(props Properties, dict *dictionary) *decoderState {
	ds := &decoderState{dict: dict}
	ds.setProperties(props)
	ds.resetState()
	return ds
}

func (ds *decoderState) setProperties(props Properties) {
	ds.props = props
	litCount := 0x300 << uint(props.LC+props.LP)
	if len(ds.litProbs) != litCount {
		ds.litProbs = make([]uint16, litCount)
	}
}

func (ds *decoderState) resetState() {
	ds.state = 0
	ds.rep0, ds.rep1, ds.rep2, ds.rep3 = 0, 0, 0, 0
	for i := range ds.isMatch {
		ds.isMatch[i] = probInit
		ds.isRep0Long[i] = probInit
	}
	for i := range ds.isRep {
		ds.isRep[i] = probInit
		ds.isRepG0[i] = probInit
		ds.isRepG1[i] = probInit
		ds.isRepG2[i] = probInit
	}
	for i := range ds.posSlot {
		for j := range ds.posSlot[i] {
			ds.posSlot[i][j] = probInit
		}
	}
	for i := range ds.specPos {
		ds.specPos[i] = probInit
	}
	for i := range ds.align {
		ds.align[i] = probInit
	}
	ds.matchLen.reset()
	ds.repLen.reset()
	for i := range ds.litProbs {
		ds.litProbs[i] = probInit
	}
}

// decodeInto decodes LZMA1 symbols from rd into out until either targetBytes
// have been emitted (when targetBytes >= 0) or an EOPM marker (dist == 0xFFFFFFFF)
// is reached. If maxOut > 0, decoding aborts if output would exceed maxOut.
func (ds *decoderState) decodeInto(rd *rangeDecoder, out *bytes.Buffer, targetBytes, maxOut int64) error {
	return ds.decodeIntoOpts(rd, out, targetBytes, maxOut, false)
}

func (ds *decoderState) decodeIntoOpts(rd *rangeDecoder, out *bytes.Buffer, targetBytes, maxOut int64, stopAtMax bool) error {
	posMask := uint32((1 << uint(ds.props.PB)) - 1)
	lpMask := uint32((1 << uint(ds.props.LP)) - 1)
	lcShift := uint(8 - ds.props.LC)

	var written int64
	for (targetBytes < 0 || written < targetBytes) && (!stopAtMax || maxOut <= 0 || written < maxOut) {
		posState := uint32(ds.dict.total) & posMask
		isMatchIdx := (ds.state << numPosBitsMax) + int(posState)
		bit, err := rd.decodeBit(&ds.isMatch[isMatchIdx])
		if err != nil {
			return err
		}
		if bit == 0 {
			// Literal byte
			var prevByte byte
			if ds.dict.total > 0 {
				prevByte, _ = ds.dict.getByte(0)
			}
			litState := ((uint32(ds.dict.total) & lpMask) << uint(ds.props.LC)) | (uint32(prevByte) >> lcShift)
			probs := ds.litProbs[litState*0x300 : (litState+1)*0x300]

			sym := uint32(1)
			if ds.state >= 7 {
				matchByte, err := ds.dict.getByte(ds.rep0)
				if err != nil {
					return err
				}
				for sym < 0x100 {
					matchBit := uint32((matchByte >> 7) & 1)
					matchByte <<= 1
					b, err := rd.decodeBit(&probs[((1+matchBit)<<8)+sym])
					if err != nil {
						return err
					}
					sym = (sym << 1) | b
					if matchBit != b {
						break
					}
				}
			}
			for sym < 0x100 {
				b, err := rd.decodeBit(&probs[sym])
				if err != nil {
					return err
				}
				sym = (sym << 1) | b
			}
			if maxOut > 0 && written >= maxOut {
				return fmt.Errorf("lzma: decoded output exceeds limit %d", maxOut)
			}
			b := byte(sym - 0x100)
			ds.dict.putByte(b)
			out.WriteByte(b)
			written++

			if ds.state < 4 {
				ds.state = 0
			} else if ds.state < 10 {
				ds.state -= 3
			} else {
				ds.state -= 6
			}
			continue
		}

		// Match or Rep
		var length uint32
		bit, err = rd.decodeBit(&ds.isRep[ds.state])
		if err != nil {
			return err
		}
		if bit == 0 {
			// Simple match
			ds.rep3 = ds.rep2
			ds.rep2 = ds.rep1
			ds.rep1 = ds.rep0

			l, err := ds.matchLen.decode(rd, posState)
			if err != nil {
				return err
			}
			length = minMatchLen + l

			if ds.state < 7 {
				ds.state = 7
			} else {
				ds.state = 10
			}

			lenState := length - minMatchLen
			if lenState >= numLenToPos {
				lenState = numLenToPos - 1
			}
			slot, err := rd.decodeBitTree(ds.posSlot[lenState][:], 6)
			if err != nil {
				return err
			}
			if slot < 4 {
				ds.rep0 = slot
			} else {
				numDirectBits := int((slot >> 1) - 1)
				dist := (2 | (slot & 1)) << uint(numDirectBits)
				if slot < 14 {
					rev, err := rd.decodeReverseBitTree(ds.specPos[dist-slot:], numDirectBits)
					if err != nil {
						return err
					}
					dist += rev
				} else {
					direct, err := rd.decodeDirectBits(numDirectBits - 4)
					if err != nil {
						return err
					}
					align, err := rd.decodeReverseBitTree(ds.align[:], 4)
					if err != nil {
						return err
					}
					dist += (direct << 4) + align
				}
				if dist == 0xFFFFFFFF {
					// End of payload marker (EOPM)
					return nil
				}
				ds.rep0 = dist
			}
		} else {
			// Repeated match
			if ds.dict.total == 0 {
				return errors.New("lzma: rep match at start of stream")
			}
			bit, err = rd.decodeBit(&ds.isRepG0[ds.state])
			if err != nil {
				return err
			}
			if bit == 0 {
				bit, err = rd.decodeBit(&ds.isRep0Long[isMatchIdx])
				if err != nil {
					return err
				}
				if bit == 0 {
					// ShortRep (length 1)
					if ds.state < 7 {
						ds.state = 9
					} else {
						ds.state = 11
					}
					if maxOut > 0 && written >= maxOut {
						return fmt.Errorf("lzma: decoded output exceeds limit %d", maxOut)
					}
					b, err := ds.dict.getByte(ds.rep0)
					if err != nil {
						return err
					}
					ds.dict.putByte(b)
					out.WriteByte(b)
					written++
					continue
				}
			} else {
				bit, err = rd.decodeBit(&ds.isRepG1[ds.state])
				if err != nil {
					return err
				}
				var dist uint32
				if bit == 0 {
					dist = ds.rep1
				} else {
					bit, err = rd.decodeBit(&ds.isRepG2[ds.state])
					if err != nil {
						return err
					}
					if bit == 0 {
						dist = ds.rep2
					} else {
						dist = ds.rep3
						ds.rep3 = ds.rep2
					}
					ds.rep2 = ds.rep1
				}
				ds.rep1 = ds.rep0
				ds.rep0 = dist
			}

			l, err := ds.repLen.decode(rd, posState)
			if err != nil {
				return err
			}
			length = minMatchLen + l
			if ds.state < 7 {
				ds.state = 8
			} else {
				ds.state = 11
			}
		}

		// Copy match bytes
		if targetBytes >= 0 && written+int64(length) > targetBytes {
			return fmt.Errorf("lzma: match length %d exceeds remaining target %d", length, targetBytes-written)
		}
		if maxOut > 0 && written+int64(length) > maxOut {
			if !stopAtMax {
				return fmt.Errorf("lzma: decoded output exceeds limit %d", maxOut)
			}
			length = uint32(maxOut - written)
		}
		for i := uint32(0); i < length; i++ {
			b, err := ds.dict.getByte(ds.rep0)
			if err != nil {
				return err
			}
			ds.dict.putByte(b)
			out.WriteByte(b)
			written++
		}
	}
	return nil
}

// DecodeRaw decodes a raw LZMA1 stream with explicit 5-byte properties header
// (1 property byte + 4-byte LE dictionary size) and expected uncompressed size
// (or -1 for EOPM-terminated streams), capped at maxOut bytes when maxOut > 0.
func DecodeRaw(r io.Reader, props5 [5]byte, uncompSize int64, maxOut int64) ([]byte, error) {
	props, err := ParseProperties(props5[0])
	if err != nil {
		return nil, err
	}
	dictSize := int(binary.LittleEndian.Uint32(props5[1:5]))
	if uncompSize >= 0 && maxOut > 0 && uncompSize > maxOut {
		return nil, fmt.Errorf("lzma: declared output size %d exceeds limit %d", uncompSize, maxOut)
	}
	var rd rangeDecoder
	if err := rd.init(r); err != nil {
		return nil, err
	}
	dict := newDictionary(dictSize)
	ds := newDecoderState(props, dict)
	var out bytes.Buffer
	if uncompSize > 0 && uncompSize <= 16<<20 {
		out.Grow(int(uncompSize))
	}
	if err := ds.decodeInto(&rd, &out, uncompSize, maxOut); err != nil {
		return nil, err
	}
	if maxOut > 0 && int64(out.Len()) > maxOut {
		return nil, fmt.Errorf("lzma: decoded output %d exceeds limit %d", out.Len(), maxOut)
	}
	return out.Bytes(), nil
}

// DecodeRawPrefix decodes up to prefixLen uncompressed bytes of a raw LZMA1
// stream, stopping cleanly once prefixLen bytes have been produced (even mid-match)
// or when EOPM is reached. Used for bounded format probing and layer peeking.
func DecodeRawPrefix(r io.Reader, props5 [5]byte, prefixLen int64) ([]byte, error) {
	if prefixLen <= 0 {
		return nil, nil
	}
	props, err := ParseProperties(props5[0])
	if err != nil {
		return nil, err
	}
	dictSize := int(binary.LittleEndian.Uint32(props5[1:5]))
	var rd rangeDecoder
	if err := rd.init(r); err != nil {
		return nil, err
	}
	dict := newDictionary(dictSize)
	ds := newDecoderState(props, dict)
	var out bytes.Buffer
	if prefixLen <= 16<<20 {
		out.Grow(int(prefixLen))
	}
	if err := ds.decodeIntoOpts(&rd, &out, -1, prefixLen, true); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecodeAlone decodes a standard 13-byte-header LZMA-Alone (.lzma) stream.
func DecodeAlone(r io.Reader, maxOut int64) ([]byte, error) {
	var hdr [13]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("lzma: read header: %w", err)
	}
	var props5 [5]byte
	copy(props5[:], hdr[0:5])
	uSize := binary.LittleEndian.Uint64(hdr[5:13])
	target := int64(-1)
	if uSize != ^uint64(0) {
		if uSize > 1<<62 {
			return nil, fmt.Errorf("lzma: invalid uncompressed size %d", uSize)
		}
		target = int64(uSize)
	}
	return DecodeRaw(r, props5, target, maxOut)
}

package jar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
)

const (
	methodAuto    int32 = -2
	methodStore   int32 = -1
	methodSixpack int32 = 0
	methodLZHUF   int32 = 1
	methodJunRLE  int32 = 2
	methodJunRLE2 int32 = 3
	methodJSW003  int32 = 4
	methodJSW004A int32 = 5

	// maxDecompSize caps unbounded streams (SIXPACK, JUNRLE, JUNRLE-2) to protect
	// against corrupt or malicious archives.
	maxDecompSize = 256 << 20
)

var junCRCShifts = [24]uint{
	1, 7, 13, 19, 2, 8, 14, 20,
	3, 9, 15, 21, 4, 10, 16, 22,
	5, 11, 17, 23, 6, 12, 18, 0,
}

// junCRC computes JARCS's custom 32-bit rolling checksum (UNJAR.EXE @ 0x3819).
func junCRC(data []byte) uint32 {
	var crc uint32
	idx := 0
	for _, b := range data {
		idx++
		if idx == 24 {
			idx = 0
		}
		crc += uint32(b) << junCRCShifts[idx]
	}
	return crc
}

func isKnownMethod(m int32) bool {
	return m >= methodAuto && m <= methodJSW004A
}

func methodName(m int32) string {
	switch m {
	case methodAuto:
		return "Auto"
	case methodStore:
		return "Store"
	case methodSixpack:
		return "SIXPACK"
	case methodLZHUF:
		return "LZHUF"
	case methodJunRLE:
		return "JUNRLE"
	case methodJunRLE2:
		return "JUNRLE-2"
	case methodJSW003:
		return "JSW003"
	case methodJSW004A:
		return "JSW004A"
	default:
		return fmt.Sprintf("Unknown(%d)", m)
	}
}

func decompress(method int32, src []byte) ([]byte, error) {
	return decompressDepth(method, src, 0)
}

func decompressDepth(method int32, src []byte, depth int) ([]byte, error) {
	if depth > 4 {
		return nil, fmt.Errorf("jar: excessive nested method wrappers")
	}
	switch method {
	case methodStore:
		out := make([]byte, len(src))
		copy(out, src)
		return out, nil
	case methodAuto:
		if len(src) < 4 {
			return nil, fmt.Errorf("jar: truncated auto-method wrapper")
		}
		inner := int32(binary.LittleEndian.Uint32(src[0:4]))
		if !isKnownMethod(inner) {
			return nil, fmt.Errorf("jar: invalid inner method %d", inner)
		}
		return decompressDepth(inner, src[4:], depth+1)
	case methodSixpack:
		return decodeSixpack(src)
	case methodLZHUF:
		return decodeLZHUF(src)
	case methodJunRLE:
		return decodeJunRLE(src)
	case methodJunRLE2:
		return decodeJunRLE2(src)
	case methodJSW003:
		return decodeJSW003(src)
	case methodJSW004A:
		return decodeJSW004A(src)
	default:
		return nil, fmt.Errorf("jar: unsupported compression method %d", method)
	}
}

// decodeSixpack implements Philip G. Gage's SIXPACK adaptive Huffman + LZSS
// decompressor as compiled into UNJAR.EXE (0x6525..0x7410).
func decodeSixpack(src []byte) ([]byte, error) {
	const (
		minCopy    = 3
		maxCopy    = 64
		copyRange  = maxCopy - minCopy + 1 // 62
		copyRanges = 6
		terminate  = 256
		firstCode  = 257
		maxChar    = firstCode + copyRanges*copyRange // 629 (0x275)
		succMax    = maxChar                          // 629
		predMax    = maxChar - 1                      // 628 (0x274)
		twiceMax   = 2*maxChar - 1                    // 1257 (0x4E9)
		maxFreq    = 2000                             // 0x7D0
	)
	copyBits := [copyRanges]int{4, 6, 8, 10, 12, 14}
	var copyMin [copyRanges]int
	sum := 0
	for i := 0; i < copyRanges; i++ {
		copyMin[i] = sum
		sum += 1 << copyBits[i]
	}
	maxDist := sum - 1
	maxBuf := maxDist + maxCopy

	var leftC [predMax + 1]int
	var rghtC [predMax + 1]int
	var dad [twiceMax + 1]int
	var freq [twiceMax + 1]int

	for i := 2; i <= twiceMax; i++ {
		dad[i] = i / 2
		freq[i] = 1
	}
	for i := 1; i <= predMax; i++ {
		leftC[i] = 2 * i
		rghtC[i] = 2*i + 1
	}

	updateFreq := func(a, b int) {
		for {
			p := dad[a]
			freq[p] = freq[a] + freq[b]
			a = p
			if a == 1 {
				break
			}
			gp := dad[a]
			if leftC[gp] == a {
				b = rghtC[gp]
			} else {
				b = leftC[gp]
			}
		}
		if freq[1] == maxFreq {
			for i := 1; i <= twiceMax; i++ {
				freq[i] >>= 1
			}
		}
	}

	updateModel := func(code int) {
		a := code + succMax
		freq[a]++
		if dad[a] == 1 {
			return
		}
		p := dad[a]
		if leftC[p] == a {
			updateFreq(a, rghtC[p])
		} else {
			updateFreq(a, leftC[p])
		}
		for {
			gp := dad[p]
			var uncle int
			if leftC[gp] == p {
				uncle = rghtC[gp]
			} else {
				uncle = leftC[gp]
			}
			if freq[a] > freq[uncle] {
				if leftC[gp] == p {
					rghtC[gp] = a
				} else {
					leftC[gp] = a
				}
				var sib int
				if leftC[p] == a {
					leftC[p] = uncle
					sib = rghtC[p]
				} else {
					rghtC[p] = uncle
					sib = leftC[p]
				}
				dad[uncle] = p
				dad[a] = gp
				updateFreq(uncle, sib)
				a = uncle
			}
			a = dad[a]
			p = dad[a]
			if p == 1 {
				break
			}
		}
	}

	// SIXPACK reads single bits MSB-first from each input byte (0x6525),
	// and assembles multi-bit codes LSB-first (0x65E6).
	pos := 0
	var bitBuf byte
	bitsLeft := 0
	readBit := func() (int, error) {
		if bitsLeft == 0 {
			if pos >= len(src) {
				return 0, io.ErrUnexpectedEOF
			}
			bitBuf = src[pos]
			pos++
			bitsLeft = 8
		}
		bitsLeft--
		b := int(bitBuf >> 7)
		bitBuf <<= 1
		return b, nil
	}
	readCode := func(n int) (int, error) {
		val := 0
		mask := 1
		for i := 0; i < n; i++ {
			b, err := readBit()
			if err != nil {
				return 0, err
			}
			if b != 0 {
				val |= mask
			}
			mask <<= 1
		}
		return val, nil
	}
	decodeSym := func() (int, error) {
		a := 1
		for a <= predMax {
			b, err := readBit()
			if err != nil {
				return 0, err
			}
			if b != 0 {
				a = rghtC[a]
			} else {
				a = leftC[a]
			}
		}
		sym := a - succMax
		updateModel(sym)
		return sym, nil
	}

	buf := make([]byte, maxBuf)
	out := make([]byte, 0, len(src)*2)
	wpos := 0

	for {
		c, err := decodeSym()
		if err != nil {
			return nil, fmt.Errorf("jar: sixpack: %w", err)
		}
		if c == terminate {
			break
		}
		if c < terminate {
			if len(out) >= maxDecompSize {
				return nil, fmt.Errorf("jar: sixpack: output exceeds limit")
			}
			out = append(out, byte(c))
			buf[wpos] = byte(c)
			wpos++
			if wpos == maxBuf {
				wpos = 0
			}
			continue
		}

		t := (c - firstCode) / copyRange
		if t < 0 || t >= copyRanges {
			return nil, fmt.Errorf("jar: sixpack: invalid symbol %d", c)
		}
		length := (c - firstCode) - t*copyRange + minCopy
		extra, err := readCode(copyBits[t])
		if err != nil {
			return nil, fmt.Errorf("jar: sixpack: %w", err)
		}
		dist := extra + length + copyMin[t]
		if dist <= 0 || dist > maxBuf {
			return nil, fmt.Errorf("jar: sixpack: invalid distance %d", dist)
		}
		if len(out)+length > maxDecompSize {
			return nil, fmt.Errorf("jar: sixpack: output exceeds limit")
		}

		srcIdx := wpos - dist
		if srcIdx < 0 {
			srcIdx += maxBuf
		}
		dstIdx := wpos
		for k := 0; k < length; k++ {
			b := buf[srcIdx]
			out = append(out, b)
			buf[dstIdx] = b
			srcIdx++
			if srcIdx == maxBuf {
				srcIdx = 0
			}
			dstIdx++
			if dstIdx == maxBuf {
				dstIdx = 0
			}
		}
		wpos += length
		if wpos >= maxBuf {
			wpos -= maxBuf
		}
	}

	return out, nil
}

// decodeLZHUF decodes JARCS Method 1: "JU" magic + uint32 LE origSize +
// standard 1989 Okumura/Yoshizaki adaptive LZHUF (-lh1-).
func decodeLZHUF(src []byte) ([]byte, error) {
	if len(src) < 6 {
		return nil, fmt.Errorf("jar: lzhuf: truncated header")
	}
	if src[0] != 'J' || src[1] != 'U' {
		return nil, fmt.Errorf("jar: lzhuf: invalid magic %q", src[:2])
	}
	origSize := int64(binary.LittleEndian.Uint32(src[2:6]))
	if origSize == 0 {
		return []byte{}, nil
	}
	capHint, err := archiveutil.CheckOutputSize(origSize, maxDecompSize)
	if err != nil {
		return nil, fmt.Errorf("jar: lzhuf: %w", err)
	}
	var out bytes.Buffer
	out.Grow(capHint)
	if err := lzhuf.DecodeLH1(bytes.NewReader(src[6:]), &out, origSize); err != nil {
		return nil, fmt.Errorf("jar: lzhuf: %w", err)
	}
	if int64(out.Len()) != origSize {
		return nil, fmt.Errorf("jar: lzhuf: decoded %d bytes, expected %d", out.Len(), origSize)
	}
	return out.Bytes(), nil
}

// decodeJunRLE decodes JARCS Method 2 (0x00 escape RLE, UNJAR.EXE @ 0x78C0).
func decodeJunRLE(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src))
	for i := 0; i < len(src); {
		b := src[i]
		i++
		if b != 0 {
			if len(out) >= maxDecompSize {
				return nil, fmt.Errorf("jar: junrle: output exceeds limit")
			}
			out = append(out, b)
			continue
		}
		if i >= len(src) {
			return nil, fmt.Errorf("jar: junrle: %w", io.ErrUnexpectedEOF)
		}
		cnt := int(src[i])
		i++
		if cnt == 0 {
			if len(out) >= maxDecompSize {
				return nil, fmt.Errorf("jar: junrle: output exceeds limit")
			}
			out = append(out, 0)
			continue
		}
		if i >= len(src) {
			return nil, fmt.Errorf("jar: junrle: %w", io.ErrUnexpectedEOF)
		}
		val := src[i]
		i++
		if len(out)+cnt > maxDecompSize {
			return nil, fmt.Errorf("jar: junrle: output exceeds limit")
		}
		for k := 0; k < cnt; k++ {
			out = append(out, val)
		}
	}
	return out, nil
}

// decodeJunRLE2 decodes JARCS Method 3 (dynamic escape byte RLE, UNJAR.EXE @ 0x7F7A).
func decodeJunRLE2(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return []byte{}, nil
	}
	esc := src[0]
	out := make([]byte, 0, len(src))
	for i := 1; i < len(src); {
		b := src[i]
		i++
		if b != esc {
			if len(out) >= maxDecompSize {
				return nil, fmt.Errorf("jar: junrle2: output exceeds limit")
			}
			out = append(out, b)
			continue
		}
		if i >= len(src) {
			return nil, fmt.Errorf("jar: junrle2: %w", io.ErrUnexpectedEOF)
		}
		cntByte := src[i]
		i++
		if cntByte == esc {
			if len(out) >= maxDecompSize {
				return nil, fmt.Errorf("jar: junrle2: output exceeds limit")
			}
			out = append(out, esc)
			continue
		}
		if i >= len(src) {
			return nil, fmt.Errorf("jar: junrle2: %w", io.ErrUnexpectedEOF)
		}
		val := src[i]
		i++
		cnt := int(cntByte)
		if cntByte > esc {
			cnt--
		}
		if len(out)+cnt > maxDecompSize {
			return nil, fmt.Errorf("jar: junrle2: output exceeds limit")
		}
		for k := 0; k < cnt; k++ {
			out = append(out, val)
		}
	}
	return out, nil
}

// decodeJSW003 decodes JARCS Method 4 (fixed-width MSB-first sliding window LZ,
// UNJAR.EXE @ 0x8A9F..0x8CE5).
func decodeJSW003(src []byte) ([]byte, error) {
	if len(src) < 6 {
		return nil, fmt.Errorf("jar: jsw003: truncated header")
	}
	origSize := int64(binary.BigEndian.Uint32(src[0:4]))
	initCap, err := archiveutil.CheckOutputSize(origSize, maxDecompSize)
	if err != nil {
		return nil, fmt.Errorf("jar: jsw003: %w", err)
	}
	xa := int(src[4])
	xb := int(src[5])
	if xa < 1 || xa > 16 || xb < 1 || xb > 16 {
		return nil, fmt.Errorf("jar: jsw003: invalid parameters xa=%d xb=%d", xa, xb)
	}

	winSize := 1 << xa
	winMask := winSize - 1
	bufSize := 1 << xb
	win := make([]byte, winSize)
	tmp := make([]byte, bufSize)
	head := 0

	br := bitreader.NewMSB(bytes.NewReader(src[6:]))
	out := make([]byte, 0, initCap)
	rem := origSize

	for rem > 0 {
		flag, err := br.ReadBit()
		if err != nil {
			return nil, fmt.Errorf("jar: jsw003: %w", err)
		}
		if flag != 0 {
			v, err := br.ReadBits(8)
			if err != nil {
				return nil, fmt.Errorf("jar: jsw003: %w", err)
			}
			b := byte(v)
			out = append(out, b)
			win[head] = b
			head = (head + 1) & winMask
			rem--
			continue
		}

		pos, err := br.ReadBits(xa)
		if err != nil {
			return nil, fmt.Errorf("jar: jsw003: %w", err)
		}
		length, err := br.ReadBits(xb)
		if err != nil {
			return nil, fmt.Errorf("jar: jsw003: %w", err)
		}
		if length == 0 || int64(length) > rem {
			return nil, fmt.Errorf("jar: jsw003: invalid match length %d (remaining %d)", length, rem)
		}
		for i := 0; i < int(length); i++ {
			b := win[(int(pos)+i)&winMask]
			tmp[i] = b
			out = append(out, b)
		}
		for i := 0; i < int(length); i++ {
			win[head] = tmp[i]
			head = (head + 1) & winMask
			rem--
		}
	}

	return out, nil
}

// decodeJSW004A decodes JARCS Method 5 (QScan ring-buffer byte-index coder,
// UNJAR.EXE @ 0x96BF..0x98DE).
func decodeJSW004A(src []byte) ([]byte, error) {
	if len(src) < 5 {
		return nil, fmt.Errorf("jar: jsw004a: truncated header")
	}
	origSize := int64(binary.BigEndian.Uint32(src[0:4]))
	initCap, err := archiveutil.CheckOutputSize(origSize, maxDecompSize)
	if err != nil {
		return nil, fmt.Errorf("jar: jsw004a: %w", err)
	}
	bits := int(src[4])
	if bits < 1 || bits > 16 {
		return nil, fmt.Errorf("jar: jsw004a: invalid bits parameter %d", bits)
	}

	bufSize := 1 << bits
	bufMask := bufSize - 1
	buf := make([]byte, bufSize)
	for i := range buf {
		buf[i] = byte(i)
	}
	head := 0

	br := bitreader.NewMSB(bytes.NewReader(src[5:]))
	out := make([]byte, 0, initCap)

	for rem := origSize; rem > 0; rem-- {
		flag, err := br.ReadBit()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("jar: jsw004a: %w", err)
		}
		var b byte
		if flag == 1 {
			v, err := br.ReadBits(8)
			if err != nil {
				return nil, fmt.Errorf("jar: jsw004a: %w", err)
			}
			b = byte(v)
		} else {
			idx, err := br.ReadBits(bits)
			if err != nil {
				return nil, fmt.Errorf("jar: jsw004a: %w", err)
			}
			b = buf[int(idx)&bufMask]
		}
		buf[head] = b
		head = (head + 1) & bufMask
		out = append(out, b)
	}

	return out, nil
}

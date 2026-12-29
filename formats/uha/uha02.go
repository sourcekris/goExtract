package uha

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const uhaHdrLenV2 = 48

type uha02Header struct {
	dosTime     uint16
	dosDate     uint16
	reserved    byte
	method      byte
	ndirs       uint16
	fileCount   uint32
	totalSize   uint32
	dataLen     uint32
	namesLen    uint32
	cmpSz1      uint32
	cmpSz2      uint32
	cmpSz3      uint32
	contentsCRC uint32
	hdrCRC      uint32

	dataOff int64
	tab0Off int64
	tab1Off int64
	tab2Off int64
	tab3Off int64
}

func uha02CodecName(m byte) string {
	switch {
	case m == 0:
		return "Store"
	case m == 1:
		return "RLE"
	case m >= 2 && m <= 7:
		return "LZW"
	case m >= 8 && m <= 43:
		return "ALZ"
	default:
		return fmt.Sprintf("UHA02-%d", m)
	}
}

// uha02Descramble decrypts a UHARC 0.2 table buffer in place using the 0.2
// default-password S-box cipher (distinct from the 0.4/0.6 cipher).
func uha02Descramble(buf []byte) {
	const pwd = "UHARC Default Password"
	var sb [256]byte
	for i := 0; i < 256; i++ {
		sb[i] = pwd[i%len(pwd)]
	}
	for off := 0; off < 256; off += 8 {
		// Raw CRC-32 register without final complement (equivalent to ^ChecksumIEEE).
		rawCRC := ^crc32.ChecksumIEEE(sb[:])
		invCRC := ^rawCRC
		for k := 0; k < 4; k++ {
			sb[off+k] ^= byte(rawCRC >> uint(8*k))
			sb[off+4+k] ^= byte(invCRC >> uint(8*k))
		}
	}
	var pos byte
	for i := range buf {
		a := sb[pos]
		pos++
		sb[pos] += a
		buf[i] ^= sb[pos]
	}
}

func parseUHA02Header(r io.ReaderAt, size int64) (*uha02Header, error) {
	if size < uhaHdrLenV2 {
		return nil, errors.New("uha: archive too small for v0.2")
	}
	var raw [uhaHdrLenV2]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return nil, err
	}
	if raw[0] != 'U' || raw[1] != 'H' || raw[2] != 'A' || raw[3] != 2 {
		return nil, errors.New("uha: invalid v0.2 signature")
	}

	var dec [uhaHdrLenV2]byte
	copy(dec[:], raw[:])
	key := raw[44]
	for i := 0; i < 40; i++ {
		dec[4+i] = raw[4+i] ^ byte(uint32(key)+uint32(i*i))
	}

	wantCRC := binary.LittleEndian.Uint32(raw[44:48])
	if crc32.ChecksumIEEE(dec[4:44]) != wantCRC {
		return nil, errors.New("uha: v0.2 header CRC mismatch")
	}

	h := &uha02Header{
		dosTime:     binary.LittleEndian.Uint16(dec[4:6]),
		dosDate:     binary.LittleEndian.Uint16(dec[6:8]),
		reserved:    dec[8],
		method:      dec[9],
		ndirs:       binary.LittleEndian.Uint16(dec[10:12]),
		fileCount:   binary.LittleEndian.Uint32(dec[12:16]),
		totalSize:   binary.LittleEndian.Uint32(dec[16:20]),
		dataLen:     binary.LittleEndian.Uint32(dec[20:24]),
		namesLen:    binary.LittleEndian.Uint32(dec[24:28]),
		cmpSz1:      binary.LittleEndian.Uint32(dec[28:32]),
		cmpSz2:      binary.LittleEndian.Uint32(dec[32:36]),
		cmpSz3:      binary.LittleEndian.Uint32(dec[36:40]),
		contentsCRC: binary.LittleEndian.Uint32(dec[40:44]),
		hdrCRC:      wantCRC,
	}

	h.dataOff = uhaHdrLenV2
	h.tab0Off = h.dataOff + int64(h.dataLen)
	h.tab1Off = h.tab0Off + int64(h.fileCount)*4
	h.tab2Off = h.tab1Off + int64(h.cmpSz1)
	h.tab3Off = h.tab2Off + int64(h.cmpSz2)
	endOff := h.tab3Off + int64(h.cmpSz3)
	if h.fileCount > uhaMaxMembers || endOff > size {
		return nil, errors.New("uha: v0.2 archive truncated")
	}
	return h, nil
}

// uha02LZWDecode implements UHARC 0.2's LSB-first LZW coder (methods 2..7),
// used for both directory tables and LZW-compressed solid streams.
func uha02LZWDecode(in []byte, method byte, outLen uint32, out []byte) error {
	if outLen == 0 {
		return nil
	}
	if uint32(len(out)) < outLen {
		return errors.New("uha: v0.2 LZW output buffer too small")
	}
	if method < 2 || method > 7 {
		return fmt.Errorf("uha: invalid v0.2 LZW method %d", method)
	}

	maxBits := uint(method) + 8
	b := uint32(1) << maxBits
	maxCode := b - 1
	parent := make([]uint16, b)
	prefix := make([]byte, b)
	tmp := make([]byte, b)
	for i := uint32(0); i < b; i++ {
		prefix[i] = byte(i)
	}

	ip := 0
	var bitbuf uint64
	var bitcnt uint
	readBits := func(n uint) (uint32, error) {
		if n == 0 {
			return 0, nil
		}
		for n > bitcnt {
			if ip >= len(in) {
				return 0, errors.New("uha: truncated v0.2 LZW stream")
			}
			bitbuf |= uint64(in[ip]) << bitcnt
			ip++
			bitcnt += 8
		}
		v := uint32(bitbuf & ((uint64(1) << n) - 1))
		bitbuf >>= n
		bitcnt -= n
		return v, nil
	}

	nextCode := func(w1 uint, ncode, var2 uint32) (uint32, error) {
		v, err := readBits(w1)
		if err != nil {
			return 0, err
		}
		var thresh uint32
		if var2 < ncode {
			thresh = ncode - var2
		}
		if v+1 >= thresh {
			bit, err := readBits(1)
			if err != nil {
				return 0, err
			}
			if bit != 0 {
				v = (ncode - 1) - v
			}
		}
		return v, nil
	}

	op := uint32(0)
	emit1 := func(v byte) {
		if op < outLen {
			out[op] = v
			op++
		}
	}

	bits := uint(9)
	ncode := uint32(1) << bits
	w1 := bits - 1
	nextFree := uint32(0x102)
	var2 := uint32(0x102)
	var prev uint32 = 0x100
	var cl byte
	pending := false

	code, err := nextCode(w1, ncode, var2)
	if err != nil {
		return err
	}
	cl = byte(code)
	prev = code
	var2++
	emit1(cl)

	for op < outLen {
		code, err := nextCode(w1, ncode, var2)
		if err != nil {
			return err
		}
		if code == 0x100 {
			bits = 9
			ncode = 1 << bits
			w1 = bits - 1
			nextFree = 0x102
			var2 = 0x102
			code, err = nextCode(w1, ncode, var2)
			if err != nil {
				return err
			}
			cl = byte(code)
			prev = code
			var2++
			emit1(cl)
			continue
		}
		if code == 0x101 {
			hi, err := readBits(8)
			if err != nil {
				return err
			}
			lo, err := readBits(8)
			if err != nil {
				return err
			}
			val, err := readBits(8)
			if err != nil {
				return err
			}
			if !pending {
				extra, err := readBits(8)
				if err != nil {
					return err
				}
				emit1(byte(extra))
				pending = true
			}
			rlen := (hi << 8) | lo
			for i := uint32(0); i < rlen && op < outLen; i++ {
				emit1(byte(val))
			}
			continue
		}

		orig := code
		special := code >= nextFree
		if special {
			code = prev
		}

		slen := uint32(0)
		cur := code
		for cur >= 0x102 {
			if slen >= b || cur >= b {
				return errors.New("uha: corrupt v0.2 LZW dictionary chain")
			}
			tmp[slen] = prefix[cur]
			slen++
			cur = uint32(parent[cur])
		}
		if cur >= b {
			return errors.New("uha: invalid v0.2 LZW root code")
		}
		root := byte(cur)
		tmp[slen] = root
		slen++
		cl = root

		if pending {
			pending = false
			if slen >= 2 {
				for i := int(slen) - 2; i >= 0; i-- {
					emit1(tmp[i])
				}
			}
		} else {
			for i := int(slen) - 1; i >= 0; i-- {
				emit1(tmp[i])
			}
		}
		if special {
			emit1(cl)
		}

		if nextFree < b {
			parent[nextFree] = uint16(prev)
			prefix[nextFree] = root
		}
		nextFree++
		if nextFree == ncode && bits < maxBits {
			ncode <<= 1
			bits++
			w1 = bits - 1
		}
		prev = orig
		if var2 <= maxCode {
			var2++
		}
	}
	return nil
}

func decodeUHA02Table(r io.ReaderAt, off int64, cmpLen uint32, method byte, decLen uint32) ([]byte, error) {
	if decLen == 0 {
		return nil, nil
	}
	rawLen := cmpLen
	if method == 0 {
		rawLen = decLen
	}
	raw := make([]byte, rawLen)
	if _, err := r.ReadAt(raw, off); err != nil {
		return nil, err
	}
	uha02Descramble(raw)
	if method == 0 {
		return raw, nil
	}
	out := make([]byte, decLen)
	if err := uha02LZWDecode(raw, method, decLen, out); err != nil {
		return nil, err
	}
	return out, nil
}

func readUHA02Members(r io.ReaderAt, h *uha02Header) ([]uhaMember, error) {
	if h.fileCount == 0 {
		return nil, nil
	}
	if h.fileCount > uhaMaxMembers {
		return nil, errors.New("uha: too many v0.2 archive members")
	}
	if uint64(h.ndirs)+uint64(h.fileCount) > uint64(h.namesLen) {
		return nil, errors.New("uha: invalid v0.2 names table length")
	}

	tab0, err := decodeUHA02Table(r, h.tab0Off, 4*h.fileCount, 0, 4*h.fileCount)
	if err != nil {
		return nil, fmt.Errorf("uha: v0.2 decode tab0: %w", err)
	}
	tab1, err := decodeUHA02Table(r, h.tab1Off, h.cmpSz1, 7, h.namesLen)
	if err != nil {
		return nil, fmt.Errorf("uha: v0.2 decode tab1: %w", err)
	}
	tab2, err := decodeUHA02Table(r, h.tab2Off, h.cmpSz2, 2, 4*h.fileCount)
	if err != nil {
		return nil, fmt.Errorf("uha: v0.2 decode tab2: %w", err)
	}
	tab3, err := decodeUHA02Table(r, h.tab3Off, h.cmpSz3, 7, 7*h.fileCount)
	if err != nil {
		return nil, fmt.Errorf("uha: v0.2 decode tab3: %w", err)
	}

	c := crc32.Update(0, crc32.IEEETable, tab0)
	c = crc32.Update(c, crc32.IEEETable, tab1)
	c = crc32.Update(c, crc32.IEEETable, tab2)
	c = crc32.Update(c, crc32.IEEETable, tab3)
	if c != h.contentsCRC {
		return nil, fmt.Errorf("uha: v0.2 contents CRC mismatch (got 0x%08X, want 0x%08X)", c, h.contentsCRC)
	}

	dirs := make([]string, h.ndirs)
	p := uint32(0)
	for i := uint32(0); i < uint32(h.ndirs); i++ {
		if p >= h.namesLen {
			return nil, errors.New("uha: v0.2 truncated directory table")
		}
		ln := uint32(tab1[p])
		p++
		if p+ln > h.namesLen {
			return nil, errors.New("uha: v0.2 truncated directory name")
		}
		dirs[i] = strings.ReplaceAll(string(tab1[p:p+ln]), "\\", "/")
		p += ln
	}

	fc := int(h.fileCount)
	members := make([]uhaMember, fc)
	var prev uint32
	for i := 0; i < fc; i++ {
		if p >= h.namesLen {
			return nil, errors.New("uha: v0.2 truncated filename table")
		}
		ln := uint32(tab1[p])
		p++
		if p+ln > h.namesLen {
			return nil, errors.New("uha: v0.2 truncated filename")
		}
		fname := strings.ReplaceAll(string(tab1[p:p+ln]), "\\", "/")
		p += ln

		dIdx := int(tab3[4*fc+i]) | (int(tab3[5*fc+i]) << 8)
		if dIdx < len(dirs) && dirs[dIdx] != "" {
			dir := strings.TrimRight(dirs[dIdx], "/")
			fname = dir + "/" + fname
		}

		delta := binary.LittleEndian.Uint32(tab3[4*i : 4*i+4])
		sz := prev - delta
		prev = sz

		dosTime := binary.LittleEndian.Uint16(tab2[2*i : 2*i+2])
		dosDate := binary.LittleEndian.Uint16(tab2[2*fc+2*i : 2*fc+2*i+2])

		members[i] = uhaMember{
			name:    strings.TrimLeft(fname, "/"),
			size:    sz,
			crc:     binary.LittleEndian.Uint32(tab0[4*i : 4*i+4]),
			modTime: archtime.FromDOSParts(dosDate, dosTime),
			dosAttr: tab3[6*fc+i],
		}
	}
	return members, nil
}

// uha02Unfilter reverses UHARC 0.2's E8/E9 executable filter on MZ/ZM files >= 1024 bytes.
func uha02Unfilter(b []byte) {
	if len(b) < 0x400 {
		return
	}
	if !((b[0] == 'M' && b[1] == 'Z') || (b[0] == 'Z' && b[1] == 'M')) {
		return
	}
	v2 := int64(len(b))
	end := len(b) - 15
	for i := 0; i < end; {
		if b[i] != 0xE8 && b[i] != 0xE9 {
			i++
			continue
		}
		v7 := int64(int32(binary.LittleEndian.Uint32(b[i+1 : i+5])))
		adv := 4
		if v7 != 0 {
			var v9 int64
			done := false
			if v7 > 0 && v7 <= v2-1 {
				t := v7
				if t == int64(i) {
					t ^= int64(i)
				}
				v9 = t - int64(i)
				done = true
			} else if v7 < 0 && v7 >= -int64(i) {
				v9 = v2 + v7
				done = true
			}
			if done {
				binary.LittleEndian.PutUint32(b[i+1:i+5], uint32(v9))
				adv = 5
			}
		}
		i += adv
	}
}

func extractUHA02(r io.ReaderAt, size int64, h *uha02Header, sink format.EntrySink) error {
	members, err := readUHA02Members(r, h)
	if err != nil {
		return err
	}
	if h.totalSize > uhaMaxDecoded {
		return errors.New("uha: v0.2 archive exceeds maximum decoded size")
	}

	solid := make([]byte, h.totalSize)
	if h.totalSize > 0 {
		if h.method == 0 {
			if h.dataOff+int64(h.totalSize) > size {
				return errors.New("uha: v0.2 truncated stored payload")
			}
			if _, err := r.ReadAt(solid, h.dataOff); err != nil {
				return err
			}
		} else {
			packed := make([]byte, h.dataLen)
			if _, err := r.ReadAt(packed, h.dataOff); err != nil {
				return err
			}
			switch {
			case h.method == 1:
				err = uhaRLEDecode(packed, solid)
			case h.method >= 2 && h.method <= 7:
				err = uha02LZWDecode(packed, h.method, h.totalSize, solid)
			case h.method >= 8 && h.method <= 43:
				err = uha02Dec3Decode(packed, h.method, h.totalSize, solid)
			default:
				err = fmt.Errorf("uha: unsupported v0.2 compression method %d", h.method)
			}
			if err != nil {
				return err
			}
		}
	}

	method := uha02CodecName(h.method)
	var ofs uint32
	for _, m := range members {
		if uint64(ofs)+uint64(m.size) > uint64(len(solid)) {
			return fmt.Errorf("uha: v0.2 member %q exceeds decoded stream", m.name)
		}
		data := solid[ofs : ofs+m.size]
		ofs += m.size

		if h.method != 0 && len(data) >= 0x400 {
			uha02Unfilter(data)
		}

		if gotCRC := uhaCRC32Member(data); gotCRC != m.crc {
			return fmt.Errorf("uha: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc)
		}

		entry := format.Entry{
			Name:    m.name,
			Size:    int64(m.size),
			ModTime: m.modTime,
			Method:  method,
			CRC:     m.crc,
			HasCRC:  true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

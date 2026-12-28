package lzma

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
)

var (
	xzHeaderMagic = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
	xzFooterMagic = []byte{'Y', 'Z'}
	crc64ECMATab  = crc64.MakeTable(crc64.ECMA)
)

const (
	xzCheckNone   = 0x00
	xzCheckCRC32  = 0x01
	xzCheckCRC64  = 0x04
	xzCheckSHA256 = 0x0A

	xzFilterDelta = 0x03
	xzFilterX86   = 0x04
	xzFilterLZMA2 = 0x21
)

type xzBlockRecord struct {
	unpaddedSize uint64
	uncompSize   uint64
}

// NewXZReader creates a streaming pure-Go XZ (.xz) reader supporting
// single- and multi-stream XZ files, LZMA2, Delta and x86 BCJ filters,
// and None / CRC32 / CRC64-ECMA / SHA-256 integrity verification.
func NewXZReader(r io.Reader) (io.Reader, error) {
	xr := &xzReader{r: r}
	if err := xr.readStreamHeader(false); err != nil {
		return nil, err
	}
	return xr, nil
}

type xzReader struct {
	r          io.Reader
	streamFlag [2]byte
	checkType  byte
	records    []xzBlockRecord

	// Active block state
	blockReader   io.Reader
	blockCompCnt  *countingReader
	blockHash     hash.Hash
	blockHdrSize  uint64
	blockWantComp int64 // -1 if unspecified
	blockWantUn   int64 // -1 if unspecified
	blockGotUn    uint64

	eof bool
	err error
}

type countingReader struct {
	r io.Reader
	n uint64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

func xzCheckSize(checkType byte) (int, error) {
	switch checkType {
	case xzCheckNone:
		return 0, nil
	case xzCheckCRC32:
		return 4, nil
	case xzCheckCRC64:
		return 8, nil
	case xzCheckSHA256:
		return 32, nil
	default:
		return 0, fmt.Errorf("xz: unsupported check type 0x%02x", checkType)
	}
}

func newXZCheckHash(checkType byte) (hash.Hash, error) {
	switch checkType {
	case xzCheckNone:
		return nil, nil
	case xzCheckCRC32:
		return crc32.NewIEEE(), nil
	case xzCheckCRC64:
		return crc64.New(crc64ECMATab), nil
	case xzCheckSHA256:
		return sha256.New(), nil
	default:
		return nil, fmt.Errorf("xz: unsupported check type 0x%02x", checkType)
	}
}

func (x *xzReader) readStreamHeader(allowEOF bool) error {
	var hdr [12]byte
	if allowEOF {
		// Skip optional 4-byte-aligned zero stream padding between concatenated streams.
		var pad [4]byte
		for {
			n, err := io.ReadFull(x.r, pad[:])
			if n == 0 && errors.Is(err, io.EOF) {
				x.eof = true
				return io.EOF
			}
			if err != nil {
				return fmt.Errorf("xz: read stream padding/header: %w", err)
			}
			if pad == [4]byte{0, 0, 0, 0} {
				continue
			}
			copy(hdr[0:4], pad[:])
			if _, err := io.ReadFull(x.r, hdr[4:12]); err != nil {
				return fmt.Errorf("xz: truncated concatenated stream header: %w", err)
			}
			break
		}
	} else {
		if _, err := io.ReadFull(x.r, hdr[:]); err != nil {
			return fmt.Errorf("xz: read stream header: %w", err)
		}
	}

	if !bytes.Equal(hdr[0:6], xzHeaderMagic) {
		return errors.New("xz: invalid stream header magic")
	}
	if hdr[6] != 0x00 || (hdr[7]&0xF0) != 0 {
		return fmt.Errorf("xz: invalid stream flags %02x %02x", hdr[6], hdr[7])
	}
	wantCRC := binary.LittleEndian.Uint32(hdr[8:12])
	if gotCRC := crc32.ChecksumIEEE(hdr[6:8]); gotCRC != wantCRC {
		return fmt.Errorf("xz: stream header CRC32 mismatch (got %08x, want %08x)", gotCRC, wantCRC)
	}
	if _, err := xzCheckSize(hdr[7] & 0x0F); err != nil {
		return err
	}
	x.streamFlag = [2]byte{hdr[6], hdr[7]}
	x.checkType = hdr[7] & 0x0F
	x.records = x.records[:0]
	return nil
}

func (x *xzReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if x.err != nil {
			return 0, x.err
		}
		if x.eof {
			return 0, io.EOF
		}
		if x.blockReader == nil {
			if err := x.nextBlockOrStream(); err != nil {
				if errors.Is(err, io.EOF) {
					x.eof = true
					return 0, io.EOF
				}
				x.err = err
				return 0, err
			}
			continue
		}

		n, err := x.blockReader.Read(p)
		if n > 0 {
			x.blockGotUn += uint64(n)
			if x.blockHash != nil {
				_, _ = x.blockHash.Write(p[:n])
			}
		}
		if errors.Is(err, io.EOF) {
			if ferr := x.finishBlock(); ferr != nil {
				x.err = ferr
				return n, ferr
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		if err != nil {
			x.err = err
			return n, err
		}
		if n > 0 {
			return n, nil
		}
	}
}

func readVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < 9; i++ {
		v |= uint64(b[i]&0x7F) << uint(i*7)
		if (b[i] & 0x80) == 0 {
			return v, i + 1, nil
		}
	}
	return 0, 0, errors.New("xz: invalid multibyte integer")
}

func readVarintFrom(r io.Reader, h hash.Hash, cnt *uint64) (uint64, error) {
	var v uint64
	var buf [1]byte
	for i := 0; i < 9; i++ {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		if h != nil {
			_, _ = h.Write(buf[:])
		}
		if cnt != nil {
			*cnt++
		}
		v |= uint64(buf[0]&0x7F) << uint(i*7)
		if (buf[0] & 0x80) == 0 {
			return v, nil
		}
	}
	return 0, errors.New("xz: varint overflow")
}

func (x *xzReader) nextBlockOrStream() error {
	var b0 [1]byte
	if _, err := io.ReadFull(x.r, b0[:]); err != nil {
		return fmt.Errorf("xz: read block/index indicator: %w", err)
	}
	if b0[0] == 0x00 {
		// End of blocks: verify Index & Stream Footer, then check for concatenated stream.
		if err := x.verifyIndexAndFooter(); err != nil {
			return err
		}
		return x.readStreamHeader(true)
	}

	hdrSize := (int(b0[0]) + 1) * 4
	hdr := make([]byte, hdrSize)
	hdr[0] = b0[0]
	if _, err := io.ReadFull(x.r, hdr[1:]); err != nil {
		return fmt.Errorf("xz: read block header: %w", err)
	}
	wantCRC := binary.LittleEndian.Uint32(hdr[hdrSize-4 : hdrSize])
	if gotCRC := crc32.ChecksumIEEE(hdr[:hdrSize-4]); gotCRC != wantCRC {
		return fmt.Errorf("xz: block header CRC32 mismatch (got %08x, want %08x)", gotCRC, wantCRC)
	}

	flags := hdr[1]
	if (flags & 0x3C) != 0 {
		return fmt.Errorf("xz: reserved block flags set (0x%02x)", flags)
	}
	numFilters := int(flags&0x03) + 1
	body := hdr[2 : hdrSize-4]
	pos := 0

	wantComp := int64(-1)
	if (flags & 0x40) != 0 {
		v, n, err := readVarint(body[pos:])
		if err != nil {
			return err
		}
		wantComp = int64(v)
		pos += n
	}
	wantUn := int64(-1)
	if (flags & 0x80) != 0 {
		v, n, err := readVarint(body[pos:])
		if err != nil {
			return err
		}
		wantUn = int64(v)
		pos += n
	}

	type filterSpec struct {
		id    uint64
		props []byte
	}
	filters := make([]filterSpec, numFilters)
	for i := 0; i < numFilters; i++ {
		fid, n, err := readVarint(body[pos:])
		if err != nil {
			return err
		}
		pos += n
		psz, n, err := readVarint(body[pos:])
		if err != nil {
			return err
		}
		pos += n
		if psz > uint64(len(body)-pos) {
			return errors.New("xz: filter properties exceed block header")
		}
		filters[i] = filterSpec{id: fid, props: body[pos : pos+int(psz)]}
		pos += int(psz)
	}
	for _, b := range body[pos:] {
		if b != 0 {
			return errors.New("xz: non-zero block header padding")
		}
	}

	// The last filter MUST be LZMA2 (0x21).
	last := filters[numFilters-1]
	if last.id != xzFilterLZMA2 || len(last.props) != 1 {
		return fmt.Errorf("xz: last filter must be LZMA2 (got 0x%x)", last.id)
	}
	dictSize, err := ParseLZMA2DictSize(last.props[0])
	if err != nil {
		return err
	}

	cr := &countingReader{r: x.r}
	var cur io.Reader = NewLZMA2Reader(cr, dictSize)

	// Apply preceding filters in reverse order (from LZMA2 output outward).
	for i := numFilters - 2; i >= 0; i-- {
		fs := filters[i]
		switch fs.id {
		case xzFilterDelta:
			if len(fs.props) != 1 {
				return errors.New("xz: invalid delta filter properties")
			}
			cur = newDeltaFilterReader(cur, int(fs.props[0])+1)
		case xzFilterX86:
			var startOff uint32
			if len(fs.props) == 4 {
				startOff = binary.LittleEndian.Uint32(fs.props)
			} else if len(fs.props) != 0 {
				return errors.New("xz: invalid x86 BCJ filter properties")
			}
			cur = newX86BCJReader(cur, startOff)
		default:
			return fmt.Errorf("xz: unsupported filter ID 0x%x", fs.id)
		}
	}

	h, err := newXZCheckHash(x.checkType)
	if err != nil {
		return err
	}
	x.blockReader = cur
	x.blockCompCnt = cr
	x.blockHash = h
	x.blockHdrSize = uint64(hdrSize)
	x.blockWantComp = wantComp
	x.blockWantUn = wantUn
	x.blockGotUn = 0
	return nil
}

func (x *xzReader) finishBlock() error {
	compRead := x.blockCompCnt.n
	if x.blockWantComp >= 0 && uint64(x.blockWantComp) != compRead {
		return fmt.Errorf("xz: block compressed size mismatch (got %d, want %d)", compRead, x.blockWantComp)
	}
	if x.blockWantUn >= 0 && uint64(x.blockWantUn) != x.blockGotUn {
		return fmt.Errorf("xz: block uncompressed size mismatch (got %d, want %d)", x.blockGotUn, x.blockWantUn)
	}

	// Block padding: 0..3 NUL bytes to align compressed data to 4 bytes.
	padLen := int((4 - (compRead % 4)) % 4)
	if padLen > 0 {
		var pad [3]byte
		if _, err := io.ReadFull(x.r, pad[:padLen]); err != nil {
			return fmt.Errorf("xz: read block padding: %w", err)
		}
		for i := 0; i < padLen; i++ {
			if pad[i] != 0 {
				return errors.New("xz: non-zero block padding byte")
			}
		}
	}

	// Verify block check bytes.
	checkLen, err := xzCheckSize(x.checkType)
	if err != nil {
		return err
	}
	if checkLen > 0 {
		gotCheck := make([]byte, checkLen)
		if _, err := io.ReadFull(x.r, gotCheck); err != nil {
			return fmt.Errorf("xz: read block check: %w", err)
		}
		if x.blockHash != nil {
			var want []byte
			switch x.checkType {
			case xzCheckCRC32:
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], x.blockHash.(hash.Hash32).Sum32())
				want = b[:]
			case xzCheckCRC64:
				var b [8]byte
				binary.LittleEndian.PutUint64(b[:], x.blockHash.(hash.Hash64).Sum64())
				want = b[:]
			case xzCheckSHA256:
				want = x.blockHash.Sum(nil)
			}
			if !bytes.Equal(gotCheck, want) {
				return fmt.Errorf("xz: block integrity check mismatch (type 0x%02x)", x.checkType)
			}
		}
	}

	x.records = append(x.records, xzBlockRecord{
		unpaddedSize: x.blockHdrSize + compRead + uint64(checkLen),
		uncompSize:   x.blockGotUn,
	})
	x.blockReader = nil
	x.blockCompCnt = nil
	x.blockHash = nil
	return nil
}

func (x *xzReader) verifyIndexAndFooter() error {
	idxHash := crc32.NewIEEE()
	_, _ = idxHash.Write([]byte{0x00}) // indicator byte already consumed
	var idxLen uint64 = 1

	numRecs, err := readVarintFrom(x.r, idxHash, &idxLen)
	if err != nil {
		return fmt.Errorf("xz: read index record count: %w", err)
	}
	if numRecs != uint64(len(x.records)) {
		return fmt.Errorf("xz: index record count %d != block count %d", numRecs, len(x.records))
	}
	for i := uint64(0); i < numRecs; i++ {
		unpad, err := readVarintFrom(x.r, idxHash, &idxLen)
		if err != nil {
			return fmt.Errorf("xz: read index record %d unpadded size: %w", i, err)
		}
		uncomp, err := readVarintFrom(x.r, idxHash, &idxLen)
		if err != nil {
			return fmt.Errorf("xz: read index record %d uncompressed size: %w", i, err)
		}
		if unpad != x.records[i].unpaddedSize || uncomp != x.records[i].uncompSize {
			return fmt.Errorf("xz: index record %d size mismatch", i)
		}
	}

	padLen := int((4 - (idxLen % 4)) % 4)
	if padLen > 0 {
		var pad [3]byte
		if _, err := io.ReadFull(x.r, pad[:padLen]); err != nil {
			return fmt.Errorf("xz: read index padding: %w", err)
		}
		for i := 0; i < padLen; i++ {
			if pad[i] != 0 {
				return errors.New("xz: non-zero index padding")
			}
		}
		_, _ = idxHash.Write(pad[:padLen])
		idxLen += uint64(padLen)
	}

	var crcBuf [4]byte
	if _, err := io.ReadFull(x.r, crcBuf[:]); err != nil {
		return fmt.Errorf("xz: read index CRC32: %w", err)
	}
	if got := binary.LittleEndian.Uint32(crcBuf[:]); got != idxHash.Sum32() {
		return fmt.Errorf("xz: index CRC32 mismatch (got %08x, want %08x)", got, idxHash.Sum32())
	}
	idxLen += 4

	var footer [12]byte
	if _, err := io.ReadFull(x.r, footer[:]); err != nil {
		return fmt.Errorf("xz: read stream footer: %w", err)
	}
	if !bytes.Equal(footer[10:12], xzFooterMagic) {
		return errors.New("xz: invalid stream footer magic")
	}
	wantFtrCRC := binary.LittleEndian.Uint32(footer[0:4])
	if got := crc32.ChecksumIEEE(footer[4:10]); got != wantFtrCRC {
		return fmt.Errorf("xz: stream footer CRC32 mismatch (got %08x, want %08x)", got, wantFtrCRC)
	}
	backSize := (uint64(binary.LittleEndian.Uint32(footer[4:8])) + 1) * 4
	if backSize != idxLen {
		return fmt.Errorf("xz: footer backward size %d != index size %d", backSize, idxLen)
	}
	if footer[8] != x.streamFlag[0] || footer[9] != x.streamFlag[1] {
		return errors.New("xz: stream footer flags mismatch")
	}
	return nil
}

// --- XZ Delta filter (0x03) ---

type deltaFilterReader struct {
	r    io.Reader
	dist byte
	pos  byte
	hist [256]byte
}

func newDeltaFilterReader(r io.Reader, dist int) io.Reader {
	return &deltaFilterReader{r: r, dist: byte(dist)}
}

func (d *deltaFilterReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	for i := 0; i < n; i++ {
		b := p[i] + d.hist[byte(d.dist+d.pos)]
		d.hist[d.pos] = b
		d.pos--
		p[i] = b
	}
	return n, err
}

// --- XZ x86 BCJ filter (0x04) ---

type x86BCJReader struct {
	r       io.Reader
	pos     uint32
	prevPos int64
	prevMsk uint32
	buf     []byte
	ready   int
	eof     bool
}

func newX86BCJReader(r io.Reader, startOffset uint32) io.Reader {
	return &x86BCJReader{
		r:       r,
		pos:     startOffset,
		prevPos: int64(startOffset) - 5,
		buf:     make([]byte, 0, 8192),
	}
}

func bcjTest86MSByte(b byte) bool {
	return b == 0x00 || b == 0xFF
}

var (
	bcjMaskToAllowed = [8]bool{true, true, true, false, true, false, false, false}
	bcjMaskToBitNum  = [8]uint{0, 1, 2, 2, 3, 3, 3, 3}
)

func (x *x86BCJReader) Read(p []byte) (int, error) {
	for x.ready == 0 {
		if x.eof {
			if len(x.buf) == 0 {
				return 0, io.EOF
			}
			// Flush remaining <5 bytes unmodified at EOF.
			x.ready = len(x.buf)
			break
		}
		var tmp [4096]byte
		n, err := x.r.Read(tmp[:])
		if n > 0 {
			x.buf = append(x.buf, tmp[:n]...)
			x.ready = x.filterBuf(x.buf)
		}
		if errors.Is(err, io.EOF) {
			x.eof = true
			if x.ready == 0 && len(x.buf) > 0 {
				x.ready = len(x.buf)
			}
			break
		}
		if err != nil {
			return 0, err
		}
	}

	n := copy(p, x.buf[:x.ready])
	copy(x.buf, x.buf[n:])
	x.buf = x.buf[:len(x.buf)-n]
	x.ready -= n
	return n, nil
}

// filterBuf applies the standard XZ x86 BCJ inverse transform to buf and returns
// the number of finalized bytes ready to emit (leaving up to 4 trailing lookahead bytes).
func (x *x86BCJReader) filterBuf(buf []byte) int {
	size := len(buf)
	if size < 5 {
		return 0
	}
	limit := size - 4
	mask := x.prevMsk
	i := 0
	for i < limit {
		if (buf[i] & 0xFE) != 0xE8 {
			i++
			continue
		}
		absPos := int64(x.pos) + int64(i)
		d := absPos - x.prevPos
		x.prevPos = absPos
		if d > 3 {
			mask = 0
		} else {
			mask = (mask << uint(d-1)) & 7
			if mask != 0 {
				if !bcjMaskToAllowed[mask] || bcjTest86MSByte(buf[i+4-int(bcjMaskToBitNum[mask])]) {
					mask = (mask << 1) | 1
					i++
					continue
				}
			}
		}

		if bcjTest86MSByte(buf[i+4]) {
			src := uint32(buf[i+1]) | (uint32(buf[i+2]) << 8) | (uint32(buf[i+3]) << 16) | (uint32(buf[i+4]) << 24)
			var dest uint32
			for {
				dest = src - (x.pos + uint32(i) + 5)
				if mask == 0 {
					break
				}
				idx := bcjMaskToBitNum[mask]
				b := byte(dest >> (24 - idx*8))
				if !bcjTest86MSByte(b) {
					break
				}
				src = dest ^ ((uint32(1) << (32 - idx*8)) - 1)
			}
			buf[i+1] = byte(dest)
			buf[i+2] = byte(dest >> 8)
			buf[i+3] = byte(dest >> 16)
			if (dest>>24)&1 != 0 {
				buf[i+4] = 0xFF
			} else {
				buf[i+4] = 0x00
			}
			i += 5
			mask = 0
		} else {
			mask = (mask << 1) | 1
			i++
		}
	}

	x.prevMsk = mask
	x.pos += uint32(i)
	return i
}

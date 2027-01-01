// Package ybs implements native extraction for Vadim Yoockin's YBS 0.03f (.ybs)
// solid block-sorting archiver (Sep 2000).
//
// YBS combines optional x86 E8/E9 CALL/JMP preprocessing, suffix-array Burrows-Wheeler
// Transform (both standard and reverse-sorted orders), Binder-style adaptive Distance
// Coding with 48 context models + 4 extra-bit models, binary-split frequency header
// coding, and a 24-bit carryless range coder, protected by per-block IEEE CRC-32.
package ybs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/bits"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic = "YBS"

	// YBS.TXT documents max block size 16 MiB (8192 * 2048); the 14-bit header
	// field allows up to 16383 * 2048 (~32 MiB).
	maxBlockUnits = 16383
	maxBlockBytes = maxBlockUnits << 11

	// Safety limits on archive metadata.
	maxFiles     = 65536
	maxFilename  = 1024
	maxSubBlocks = 65536
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for YBS (.ybs) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "ybs" }
func (f *Format) Name() string         { return "YBS Archive" }
func (f *Format) Extensions() []string { return []string{"ybs"} }
func (f *Format) Headerless() bool     { return false }

// archiveHeader stores the decoded global header flags from a YBS stream.
type archiveHeader struct {
	maxBlockSize      uint32
	maxBlockBits      uint
	noFilter          bool // 0x1d68c bit 6 (0x40)
	flag45            uint8
	multiSubBlocks    bool // 0x1d68b bits 0..1 != 0
	skipBWT           bool // 0x1d68c bit 7 (0x80)
	bwtRev            bool // (0x1d688 bit 5) ^ 1
	rawEntropy        bool // 0x1d68d bit 0 (0x01): skip range/DC coding
	e8e9FilterEnabled bool // 0x1d68b bits 2..3 != 0
	extraChunkFlag    bool // 0x1d689 bits 6..7 != 0
	headerBytes       int
}

type fileRecord struct {
	name      string
	origSize  uint32
	remaining uint32
	written   uint32
	atime     uint32
	mtime     uint32
	data      []byte
	emitted   bool
}

type chunkDesc struct {
	fileIdx    int
	origLen    uint32
	decLen     uint32
	filterType uint8
	escE8      byte
	escE9      byte
}

type subBlockDesc struct {
	off    uint32
	size   uint32
	bwtRev bool
}

// lsbReader implements YBS's 32-bit LSB-first bitstream reader (0x198a4/0x198a8).
type lsbReader struct {
	data     []byte
	pos      int
	buf      uint32
	bitCount uint
}

func newLSBReader(data []byte) *lsbReader {
	return &lsbReader{data: data}
}

func (r *lsbReader) remainingBytes() int {
	return len(r.data) - r.pos
}

func (r *lsbReader) resetBits() {
	r.buf = 0
	r.bitCount = 0
}

func (r *lsbReader) readByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *lsbReader) readBytes(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.data[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *lsbReader) readUint32LE() (uint32, error) {
	b, err := r.readBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *lsbReader) readBits(n uint) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n > 25 {
		return 0, fmt.Errorf("ybs: invalid bit width %d", n)
	}
	for r.bitCount < n {
		b, err := r.readByte()
		if err != nil {
			return 0, err
		}
		r.buf = (r.buf >> 8) | (uint32(b) << 24)
		r.bitCount += 8
	}
	val := (r.buf >> (32 - r.bitCount)) & ((uint32(1) << n) - 1)
	r.bitCount -= n
	return val, nil
}

func (r *lsbReader) remainingBitsZero() bool {
	if r.bitCount == 0 {
		return true
	}
	rem := r.buf >> (32 - r.bitCount)
	return rem == 0
}

func bitLen32(v uint32) uint {
	return uint(bits.Len32(v))
}

func parseHeader(br *lsbReader, strictPadding bool) (archiveHeader, error) {
	var h archiveHeader
	sig, err := br.readBytes(3)
	if err != nil || string(sig) != magic {
		return h, errors.New("ybs: invalid magic")
	}

	units, err := br.readBits(14)
	if err != nil {
		return h, err
	}
	if units == 0 || units > maxBlockUnits {
		return h, fmt.Errorf("ybs: invalid block size units %d", units)
	}
	h.maxBlockSize = units << 11
	h.maxBlockBits = bitLen32(h.maxBlockSize)

	noFiltBit, err := br.readBits(1)
	if err != nil {
		return h, err
	}
	h.noFilter = noFiltBit != 0
	if !h.noFilter {
		f45, err := br.readBits(1)
		if err != nil {
			return h, err
		}
		h.flag45 = uint8(f45)
		ms, err := br.readBits(1)
		if err != nil {
			return h, err
		}
		h.multiSubBlocks = ms != 0
	}

	skipBWTBit, err := br.readBits(1)
	if err != nil {
		return h, err
	}
	h.skipBWT = skipBWTBit != 0
	h.bwtRev = true
	if !h.skipBWT {
		revBit, err := br.readBits(1)
		if err != nil {
			return h, err
		}
		// 0x8d95 XORs 0x1d688 bit 5 with 1: bit 0 => bwtRev=true, bit 1 => bwtRev=false.
		h.bwtRev = revBit == 0
	}

	rawBit, err := br.readBits(1)
	if err != nil {
		return h, err
	}
	h.rawEntropy = rawBit != 0

	if !h.noFilter {
		e8e9Bit, err := br.readBits(1)
		if err != nil {
			return h, err
		}
		h.e8e9FilterEnabled = e8e9Bit != 0
		extraBit, err := br.readBits(1)
		if err != nil {
			return h, err
		}
		h.extraChunkFlag = extraBit != 0
	}

	if strictPadding && !br.remainingBitsZero() {
		return h, errors.New("ybs: non-zero header padding bits")
	}
	br.resetBits()
	h.headerBytes = br.pos
	return h, nil
}

func isValidFilenameByte(b byte) bool {
	return b >= 0x20 && b != 0x7F
}

func parseFileTable(br *lsbReader) ([]fileRecord, error) {
	var files []fileRecord
	for {
		first, err := br.readByte()
		if err != nil {
			return nil, err
		}
		if first == 0 {
			break
		}
		if len(files) >= maxFiles {
			return nil, errors.New("ybs: too many files in table")
		}
		nameBytes := []byte{first}
		for {
			b, err := br.readByte()
			if err != nil {
				return nil, err
			}
			if b == 0 {
				break
			}
			if len(nameBytes) >= maxFilename {
				return nil, errors.New("ybs: filename too long")
			}
			nameBytes = append(nameBytes, b)
		}
		origSize, err := br.readUint32LE()
		if err != nil {
			return nil, err
		}
		atime, err := br.readUint32LE()
		if err != nil {
			return nil, err
		}
		mtime, err := br.readUint32LE()
		if err != nil {
			return nil, err
		}
		clean, err := archiveutil.CleanName(nameBytes)
		if err != nil {
			return nil, fmt.Errorf("ybs: invalid filename: %w", err)
		}
		files = append(files, fileRecord{
			name:      clean,
			origSize:  origSize,
			remaining: origSize,
			atime:     atime,
			mtime:     mtime,
		})
	}
	if len(files) == 0 {
		return nil, errors.New("ybs: empty file table")
	}
	return files, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	// Minimum YBS archive: "YBS"(3) + header bits(3) + 1-char name(2) + sizes/times(12) + NUL(1) + CRC(4) = 25 bytes.
	if size < 25 {
		return format.ProbeResult{}
	}
	readLen := size
	if readLen > 8192 {
		readLen = 8192
	}
	header, err := archiveutil.ReadSlice(r, size, 0, readLen)
	if err != nil || len(header) < 20 {
		return format.ProbeResult{}
	}
	if header[0] != 'Y' || header[1] != 'B' || header[2] != 'S' {
		return format.ProbeResult{}
	}
	br := newLSBReader(header)
	h, err := parseHeader(br, true)
	if err != nil {
		return format.ProbeResult{}
	}
	// YBS's documented maximum block size is 16 MiB (8192 * 2 KiB).
	if h.maxBlockSize > 16<<20 {
		return format.ProbeResult{}
	}
	// Validate at least the first file table entry (and any additional entries
	// that fit inside the probe buffer).
	pos := br.pos
	if pos >= len(header) || header[pos] == 0 {
		return format.ProbeResult{}
	}
	entriesValidated := 0
	for pos < len(header) {
		if header[pos] == 0 {
			if entriesValidated > 0 {
				return format.ProbeResult{Confidence: format.ConfidenceExact}
			}
			return format.ProbeResult{}
		}
		nameStart := pos
		for pos < len(header) && header[pos] != 0 {
			if !isValidFilenameByte(header[pos]) {
				return format.ProbeResult{}
			}
			if pos-nameStart >= 260 {
				return format.ProbeResult{}
			}
			pos++
		}
		if pos >= len(header) {
			// Filename was truncated by probe buffer boundary.
			if entriesValidated > 0 {
				return format.ProbeResult{Confidence: format.ConfidenceExact}
			}
			return format.ProbeResult{}
		}
		if pos == nameStart {
			return format.ProbeResult{}
		}
		pos++ // skip NUL
		if pos+12 > len(header) {
			// Metadata truncated by probe buffer boundary.
			if entriesValidated > 0 {
				return format.ProbeResult{Confidence: format.ConfidenceExact}
			}
			return format.ProbeResult{}
		}
		origSize := binary.LittleEndian.Uint32(header[pos : pos+4])
		if origSize > 1<<30 {
			return format.ProbeResult{}
		}
		pos += 12
		entriesValidated++
	}
	if entriesValidated > 0 {
		return format.ProbeResult{Confidence: format.ConfidenceExact}
	}
	return format.ProbeResult{}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return nil, err
	}
	br := newLSBReader(data)
	if _, err := parseHeader(br, false); err != nil {
		return nil, err
	}
	files, err := parseFileTable(br)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(files))
	for i, fr := range files {
		entries[i] = makeEntry(fr)
	}
	return entries, nil
}

func makeEntry(fr fileRecord) format.Entry {
	e := format.Entry{
		Name:   fr.name,
		Size:   int64(fr.origSize),
		Method: "YBS",
	}
	if fr.mtime != 0 {
		e.ModTime = time.Unix(int64(fr.mtime), 0).UTC()
	}
	return e
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	br := newLSBReader(data)
	hdr, err := parseHeader(br, false)
	if err != nil {
		return err
	}
	files, err := parseFileTable(br)
	if err != nil {
		return err
	}

	var totalOrig int64
	for _, fr := range files {
		totalOrig += int64(fr.origSize)
	}
	if totalOrig > 0 {
		if _, err := archiveutil.CheckOutputSize(totalOrig, 0); err != nil {
			return fmt.Errorf("ybs: %w", err)
		}
	}
	if hdr.maxBlockSize > maxBlockBytes {
		return fmt.Errorf("ybs: block size %d exceeds limit", hdr.maxBlockSize)
	}

	fileIdxBits := uint(0)
	if len(files) > 1 {
		fileIdxBits = bitLen32(uint32(len(files) - 1))
	}

	dec := newDCState()
	blockBuf := make([]byte, hdr.maxBlockSize)
	var bwtScratch []byte

	for br.remainingBytes() > 0 {
		// Read block header (arc_read 0x8603).
		numChunks := uint32(1)
		if fileIdxBits > 0 {
			v, err := br.readBits(fileIdxBits)
			if err != nil {
				return err
			}
			numChunks = v + 1
		}
		if int(numChunks) > len(files) {
			return fmt.Errorf("ybs: chunk count %d exceeds file count %d", numChunks, len(files))
		}

		chunks := make([]chunkDesc, numChunks)
		var totalBlockSize uint32
		for c := uint32(0); c < numChunks; c++ {
			var cd chunkDesc
			if fileIdxBits > 0 {
				idx, err := br.readBits(fileIdxBits)
				if err != nil {
					return err
				}
				cd.fileIdx = int(idx)
			}
			if cd.fileIdx < 0 || cd.fileIdx >= len(files) {
				return fmt.Errorf("ybs: invalid file index %d", cd.fileIdx)
			}
			fr := &files[cd.fileIdx]
			cd.origLen = fr.remaining
			if c == numChunks-1 {
				fullBit, err := br.readBits(1)
				if err != nil {
					return err
				}
				if fullBit == 0 {
					w := bitLen32(fr.remaining)
					if w > hdr.maxBlockBits {
						w = hdr.maxBlockBits
					}
					v, err := br.readBits(w)
					if err != nil {
						return err
					}
					cd.origLen = v
				}
			}
			if cd.origLen > fr.remaining {
				return fmt.Errorf("ybs: chunk length %d exceeds file remaining %d", cd.origLen, fr.remaining)
			}
			cd.decLen = cd.origLen
			sameLenBit, err := br.readBits(1)
			if err != nil {
				return err
			}
			if sameLenBit == 0 {
				w := bitLen32(cd.origLen + (cd.origLen >> 2))
				v, err := br.readBits(w)
				if err != nil {
					return err
				}
				cd.decLen = v
			}
			fr.remaining -= cd.origLen
			if uint64(totalBlockSize)+uint64(cd.decLen) > uint64(hdr.maxBlockSize) {
				return fmt.Errorf("ybs: block size %d exceeds max block size %d", uint64(totalBlockSize)+uint64(cd.decLen), hdr.maxBlockSize)
			}
			totalBlockSize += cd.decLen

			if !hdr.noFilter {
				if hdr.e8e9FilterEnabled && cd.origLen > 0x7FF {
					ft, err := br.readBits(2)
					if err != nil {
						return err
					}
					cd.filterType = uint8(ft)
					switch cd.filterType {
					case 1:
						e9, err := br.readBits(8)
						if err != nil {
							return err
						}
						e8, err := br.readBits(8)
						if err != nil {
							return err
						}
						cd.escE9 = byte(e9)
						cd.escE8 = byte(e8)
					case 2, 3:
						esc, err := br.readBits(8)
						if err != nil {
							return err
						}
						cd.escE9 = byte(esc)
						cd.escE8 = byte(esc)
					}
				}
				if hdr.extraChunkFlag {
					if _, err := br.readBits(2); err != nil {
						return err
					}
				}
			}
			chunks[c] = cd
		}

		// Sub-block partition (0x8d84..0x8ef5).
		var subBlocks []subBlockDesc
		if !hdr.multiSubBlocks {
			subBlocks = []subBlockDesc{{
				off:    0,
				size:   totalBlockSize,
				bwtRev: hdr.bwtRev,
			}}
		} else {
			var off uint32
			for off < totalBlockSize {
				if len(subBlocks) >= maxSubBlocks {
					return errors.New("ybs: too many sub-blocks")
				}
				w := bitLen32(totalBlockSize - off)
				subLen, err := br.readBits(w)
				if err != nil {
					return err
				}
				if subLen == 0 || off+subLen > totalBlockSize {
					return fmt.Errorf("ybs: invalid sub-block length %d at offset %d/%d", subLen, off, totalBlockSize)
				}
				subBlocks = append(subBlocks, subBlockDesc{
					off:    off,
					size:   subLen,
					bwtRev: hdr.bwtRev,
				})
				off += subLen
			}
		}
		br.resetBits()

		// Decode each sub-block into blockBuf[sb.off : sb.off+sb.size].
		for _, sb := range subBlocks {
			if sb.size == 0 {
				continue
			}
			if cap(bwtScratch) < int(sb.size) {
				bwtScratch = make([]byte, sb.size)
			}
			tmp := bwtScratch[:sb.size]
			dst := blockBuf[sb.off : sb.off+sb.size]
			if err := dec.decodeSubBlock(br, hdr, sb, dst, tmp); err != nil {
				return err
			}
		}

		// Verify block CRC-32 (0xc4a9..0xc524).
		wantCRC, err := br.readUint32LE()
		if err != nil {
			return fmt.Errorf("ybs: truncated block CRC: %w", err)
		}
		var gotCRC uint32
		if totalBlockSize == 0 {
			gotCRC = 1
		} else {
			gotCRC = crc32.ChecksumIEEE(blockBuf[:totalBlockSize])
		}
		if gotCRC != wantCRC {
			return fmt.Errorf("ybs: block CRC mismatch: got 0x%08x, want 0x%08x", gotCRC, wantCRC)
		}

		// Apply per-chunk x86 filter undo and dispatch bytes to files (0xc5af..0xc7ce).
		var blockPos uint32
		for _, cd := range chunks {
			if blockPos+cd.origLen > totalBlockSize {
				return fmt.Errorf("ybs: chunk overflows block buffer")
			}
			chunkSlice := blockBuf[blockPos : blockPos+cd.origLen]
			blockPos += cd.origLen

			fr := &files[cd.fileIdx]
			if !hdr.noFilter && cd.filterType != 0 {
				undoE8E9Filter(cd, chunkSlice, fr.written)
			}
			if fr.data == nil && fr.origSize > 0 {
				fr.data = make([]byte, 0, fr.origSize)
			}
			fr.data = append(fr.data, chunkSlice...)
			fr.written += cd.origLen

			if fr.remaining == 0 && !fr.emitted {
				fr.emitted = true
				if err := emitFile(sink, fr, opts); err != nil {
					return err
				}
				fr.data = nil
			}
		}
	}

	// Verify all files completed and emit any remaining 0-byte files.
	for i := range files {
		fr := &files[i]
		if fr.remaining != 0 {
			return fmt.Errorf("ybs: truncated archive: file %q missing %d bytes", fr.name, fr.remaining)
		}
		if !fr.emitted {
			fr.emitted = true
			if err := emitFile(sink, fr, opts); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitFile(sink format.EntrySink, fr *fileRecord, _ format.ExtractOptions) error {
	if sink == nil {
		return nil
	}
	payload := fr.data
	if payload == nil {
		payload = []byte{}
	}
	return sink.WriteEntry(makeEntry(*fr), bytes.NewReader(payload))
}

// undoE8E9Filter reverses YBS's x86 E8 (CALL) / E9 (JMP) filter (0xa254..0xa388).
func undoE8E9Filter(cd chunkDesc, buf []byte, fileOffset uint32) {
	if len(buf) <= 4 {
		return
	}
	limit := len(buf) - 4
	pos := fileOffset
	for i := 0; i < limit; i, pos = i+1, pos+1 {
		op := buf[i]
		if op == 0xE8 && buf[i+1] == cd.escE8 {
			addr := (uint32(buf[i+2]^0xAA) << 16) | (uint32(buf[i+3]) << 8) | uint32(buf[i+4])
			rel := addr - pos
			binary.LittleEndian.PutUint32(buf[i+1:i+5], rel)
			i += 4
			pos += 4
		} else if cd.filterType != 3 && op == 0xE9 && buf[i+1] == cd.escE9 {
			addr := (uint32(buf[i+2]^0x99) << 16) | (uint32(buf[i+3]) << 8) | uint32(buf[i+4])
			rel := addr - pos
			binary.LittleEndian.PutUint32(buf[i+1:i+5], rel)
			i += 4
			pos += 4
		}
	}
}

// ---------------------------------------------------------------------------
// 24-bit Range Decoder (0x1b81, 0x1f22, 0x396a)
// ---------------------------------------------------------------------------

type rangeDecoder struct {
	br   *lsbReader
	code uint32
	rng  uint32
}

func newRangeDecoder(br *lsbReader) (*rangeDecoder, error) {
	// Discard 1 dummy leading byte from carryless encoder, then read 3 bytes BE (0x6be8..0x6c40).
	if _, err := br.readByte(); err != nil {
		return nil, err
	}
	b, err := br.readBytes(3)
	if err != nil {
		return nil, err
	}
	return &rangeDecoder{
		br:   br,
		code: (uint32(b[0]) << 16) | (uint32(b[1]) << 8) | uint32(b[2]),
		rng:  0xFFFFFF,
	}, nil
}

func (rc *rangeDecoder) readByteEOFZero() byte {
	b, err := rc.br.readByte()
	if err != nil {
		return 0
	}
	return b
}

// decodeUniform decodes an equiprobable value in [0, total-1] (0x1b81).
func (rc *rangeDecoder) decodeUniform(total uint32) (uint32, error) {
	if total == 0 {
		return 0, errors.New("ybs: zero uniform range")
	}
	ebx := total
	shift := uint(32)
	for ebx <= rc.rng {
		ebx <<= 8
		shift -= 8
	}
	q := (uint64(rc.rng) << 32) / uint64(ebx)
	if q&0xFF000000 != 0 {
		shift -= 8
		q >>= 8
	}
	rc.rng = uint32(q)
	if rc.rng == 0 {
		return 0, errors.New("ybs: range coder underflow")
	}

	val64 := uint64(rc.code)
	for n := shift / 8; n > 0; n-- {
		val64 = (val64 << 8) | uint64(rc.readByteEOFZero())
	}
	sym := val64 / uint64(rc.rng)
	if sym >= uint64(total) {
		return 0, fmt.Errorf("ybs: uniform symbol %d out of range %d", sym, total)
	}
	rc.code = uint32(val64 - sym*uint64(rc.rng))
	return uint32(sym), nil
}

// decodeModel decodes a symbol from an adaptive frequency model and updates it (0x1f22 + 0x529c).
func (rc *rangeDecoder) decodeModel(m *freqModel) (uint32, error) {
	if m.total == 0 {
		return 0, errors.New("ybs: zero model total")
	}
	step := rc.rng / m.total
	if step == 0 {
		return 0, errors.New("ybs: range coder step underflow")
	}
	rem := rc.rng % m.total

	var sym uint32
	if rc.code < rem {
		sym = 0
		rc.rng = m.freqs[0]*step + rem
	} else {
		target := (rc.code - rem) / step
		cum := m.freqs[0]
		if cum > target {
			sym = 0
			rc.rng = m.freqs[0]*step + rem
		} else {
			for sym = 1; sym < m.n; sym++ {
				f := m.freqs[sym]
				cum += f
				if cum > target {
					lowCum := cum - f
					rc.rng = f * step
					rc.code -= rem + lowCum*step
					break
				}
			}
			if sym >= m.n {
				return 0, fmt.Errorf("ybs: range symbol out of range (target=%d, total=%d)", target, m.total)
			}
		}
	}

	for rc.rng < 0x10000 {
		rc.rng <<= 8
		rc.code = (rc.code << 8) | uint32(rc.readByteEOFZero())
	}

	// Adaptive model update (0x529c..0x52eb).
	m.total += m.inc
	m.freqs[sym] += m.inc
	if m.total&0x2000 != 0 {
		var tot uint32
		for i := uint32(0); i < m.n; i++ {
			v := (m.freqs[i] + 1) >> 1
			m.freqs[i] = v
			tot += v
		}
		m.total = tot
	}
	return sym, nil
}

// decodeFreqs decodes the 256-symbol byte histogram using recursive binary splitting (0x396a).
func (rc *rangeDecoder) decodeFreqs(subSize uint32) ([256]uint32, error) {
	var cdf [257]uint32
	cdf[0] = 0
	cdf[256] = subSize
	p0 := uint32(8)
	ptot := uint32(16)

	for step := 256; step > 1; step >>= 1 {
		half := step >> 1
		for lo := 0; lo < 256; lo += step {
			tot := cdf[lo+step] - cdf[lo]
			if tot == 0 {
				cdf[lo+half] = cdf[lo]
				continue
			}
			q := (tot + 2) >> 2
			var v uint32
			if q == 0 {
				var err error
				v, err = rc.decodeUniform(tot + 1)
				if err != nil {
					return [256]uint32{}, err
				}
			} else {
				// Binary range decode with (p0, ptot).
				rstep := rc.rng / ptot
				if rstep == 0 {
					return [256]uint32{}, errors.New("ybs: freq header range underflow")
				}
				rem := rc.rng % ptot
				thresh := p0*rstep + rem
				var bit uint32
				if rc.code < thresh {
					bit = 0
					rc.rng = thresh
				} else {
					bit = 1
					rc.code -= thresh
					rc.rng = (ptot - p0) * rstep
				}
				for rc.rng < 0x10000 {
					rc.rng <<= 8
					rc.code = (rc.code << 8) | uint32(rc.readByteEOFZero())
				}

				if bit == 1 {
					var err error
					v, err = rc.decodeUniform(2 * q)
					if err != nil {
						return [256]uint32{}, err
					}
					if v >= q {
						v = tot - 2*q + 1 + v
					}
					ptot += 2
				} else {
					var err error
					v, err = rc.decodeUniform(tot - 2*q + 1)
					if err != nil {
						return [256]uint32{}, err
					}
					v += q
					p0 += 2
					ptot += 2
				}
			}
			if v > tot {
				return [256]uint32{}, errors.New("ybs: corrupt frequency split")
			}
			cdf[lo+half] = cdf[lo] + v
		}
	}

	var freq [256]uint32
	for i := 0; i < 256; i++ {
		if cdf[i+1] < cdf[i] {
			return [256]uint32{}, errors.New("ybs: non-monotonic frequency CDF")
		}
		freq[i] = cdf[i+1] - cdf[i]
	}
	return freq, nil
}

// ---------------------------------------------------------------------------
// Distance Coding State & Decoder (0x3bb1, 0x5129..0x5daa)
// ---------------------------------------------------------------------------

type freqModel struct {
	n     uint32
	total uint32
	inc   uint32
	freqs [26]uint32
}

type dcState struct {
	models    [48]freqModel
	ex2       freqModel
	ex4       freqModel
	ex8       freqModel
	ex8b      freqModel
	runMetric int32
	avg       [256]uint32
	recip     [256]uint32
}

func newDCState() *dcState {
	s := &dcState{}
	for i := 0; i < 48; i++ {
		s.models[i] = freqModel{
			n:     24,
			total: 2048,
			inc:   3,
			freqs: initModelFreqs[i],
		}
	}
	s.ex2 = freqModel{n: 2, total: 2048, inc: 3}
	copy(s.ex2.freqs[:2], []uint32{1271, 777})

	s.ex4 = freqModel{n: 4, total: 2048, inc: 3}
	copy(s.ex4.freqs[:4], []uint32{740, 530, 404, 374})

	s.ex8 = freqModel{n: 8, total: 2048, inc: 3}
	copy(s.ex8.freqs[:8], []uint32{379, 320, 294, 230, 243, 200, 198, 184})

	s.ex8b = freqModel{n: 8, total: 2048, inc: 3}
	copy(s.ex8b.freqs[:8], []uint32{412, 350, 302, 297, 207, 161, 163, 156})

	for k := uint32(1); k < 256; k++ {
		s.recip[k] = 0x4000 / k
	}
	return s
}

// initModels updates model alphabet size n and recomputes totals in-place across
// sub-blocks without resetting learned frequencies (0x3bb1..0x42e5).
func (s *dcState) initModels(n uint32) {
	if n > 26 {
		n = 26
	}
	for i := range s.models {
		m := &s.models[i]
		m.n = n
		var tot uint32
		for j := uint32(0); j < n; j++ {
			tot += m.freqs[j]
		}
		m.total = tot
	}
	for _, m := range []*freqModel{&s.ex2, &s.ex4, &s.ex8, &s.ex8b} {
		var tot uint32
		for j := uint32(0); j < m.n; j++ {
			tot += m.freqs[j]
		}
		m.total = tot
	}
}

func (s *dcState) decodeDistance(rc *rangeDecoder, ctx int) (sym uint32, val uint32, err error) {
	sym, err = rc.decodeModel(&s.models[ctx])
	if err != nil {
		return 0, 0, err
	}
	switch {
	case sym <= 1:
		return sym, sym, nil
	case sym == 2:
		ex, err := rc.decodeModel(&s.ex2)
		return sym, 2 | ex, err
	case sym == 3:
		ex, err := rc.decodeModel(&s.ex4)
		return sym, 4 | ex, err
	case sym == 4:
		ex, err := rc.decodeModel(&s.ex8)
		return sym, 8 | ex, err
	default:
		if sym > 26 {
			return 0, 0, fmt.Errorf("ybs: distance symbol %d out of range", sym)
		}
		hi3, err := rc.decodeModel(&s.ex8b)
		if err != nil {
			return 0, 0, err
		}
		loMask := uint32(0xFFFFFF) >> uint(28-sym)
		lo, err := rc.decodeUniform(loMask + 1)
		if err != nil {
			return 0, 0, err
		}
		val = (uint32(1) << (sym - 1)) | (hi3 << (sym - 4)) | lo
		return sym, val, nil
	}
}

func (s *dcState) updateStats(c byte, sym uint32, refAvg uint32, w *[256]uint32, sum *[256]uint32) {
	sum[c] += 6 * sym
	w[c] += 6

	diff := int32(sym) - int32(refAvg)
	absDiff := diff
	if absDiff < 0 {
		absDiff = -absDiff
	}
	if uint32(absDiff) > 1 {
		if diff > 0 {
			extra := uint32(diff * 5)
			w[c] += extra
			sum[c] += extra * sym
			s.runMetric += absDiff
		}
		if uint32(absDiff) > 3 {
			w[c] >>= 1
			sum[c] >>= 1
			if uint32(absDiff) > 9 {
				w[c] >>= 1
				sum[c] >>= 1
			}
		}
	}
	if s.runMetric != 0 {
		s.runMetric--
	}
	if w[c] > 0x7F {
		w[c] >>= 1
		sum[c] >>= 1
	}
	wi := w[c]
	if wi == 0 {
		wi = 1
	}
	if wi > 255 {
		wi = 255
	}
	s.avg[c] = (sum[c] * s.recip[wi]) >> 14
}

func (s *dcState) decodeDC(rc *rangeDecoder, freq [256]uint32, dst []byte) error {
	subSize := uint32(len(dst))
	if subSize == 0 {
		return nil
	}
	s.initModels(uint32(bitLen32(subSize)) + 1)

	var remFreq [256]int32
	for i := 0; i < 256; i++ {
		remFreq[i] = int32(freq[i])
	}
	var w, sum [256]uint32
	for i := 0; i < 256; i++ {
		w[i] = 8
		sum[i] = 128
	}

	var nextSym [256]byte
	var nextPos [257]int32
	nextPos[256] = 0x7FFFFFF
	negSize := -int32(subSize)

	// Phase 1: decode first occurrence of each symbol present in the sub-block (0x5200..0x5753).
	for c := 0; c < 256; c++ {
		nextSym[c] = byte(c)
		nextPos[c] = 1
		if remFreq[c] == 0 {
			continue
		}
		remFreq[c]--

		var p int32
		if c == 255 && nextPos[0] != negSize {
			p = negSize
		} else {
			ctx := 11
			if s.runMetric > 4 {
				ctx = 47
			}
			sym, val, err := s.decodeDistance(rc, ctx)
			if err != nil {
				return err
			}
			s.updateStats(byte(c), sym, 16, &w, &sum)
			p = int32(val) - int32(subSize)
		}

		// Insert (p, byte(c)) into sorted nextPos[0..c], bumping p past earlier positions.
		curPos := p
		curSym := byte(c)
		j := 0
		for j < c && curPos >= nextPos[j] {
			j++
			curPos++
		}
		if curPos < negSize || curPos >= 0 {
			return fmt.Errorf("ybs: initial DC position %d out of range [%d, 0)", curPos, negSize)
		}
		for k := j; k < c; k++ {
			nextPos[k], curPos = curPos, nextPos[k]
			nextSym[k], curSym = curSym, nextSym[k]
		}
		nextPos[c] = curPos
		nextSym[c] = curSym
	}

	if nextPos[0] != negSize {
		return fmt.Errorf("ybs: corrupt DC stream (first pos %d != %d)", nextPos[0], negSize)
	}

	// Phase 2: reconstruct the full sub-block (0x5759..0x5da0).
	curSym := nextSym[0]
	nextStop := nextPos[1] - 1
	for pos := negSize; pos < 0; pos++ {
		dst[int32(subSize)+pos] = curSym
		if pos < nextStop {
			remFreq[curSym]--
			continue
		}

		if remFreq[curSym] < 0 {
			return errors.New("ybs: corrupt DC stream (negative remaining frequency)")
		}
		if remFreq[curSym] == 0 {
			copy(nextSym[0:255], nextSym[1:256])
			copy(nextPos[0:255], nextPos[1:256])
			nextPos[255] = 1
			curSym = nextSym[0]
			nextStop = nextPos[1] - 1
			continue
		}

		remFreq[curSym]--

		// Context selection (0x57d0..0x586a).
		flag := byte(0)
		if nextPos[2] > pos+2 {
			flag = 1
		}
		neighborAvg := s.avg[nextSym[1]]
		if flag == 0 && nextPos[3] > pos+3 {
			if a2 := s.avg[nextSym[2]]; neighborAvg > a2 {
				neighborAvg = a2
			}
			flag = 2
		}

		prevAvg := s.avg[curSym]
		ctx := int(prevAvg)
		if ctx > 11 {
			ctx = 11
		}
		switch {
		case flag&1 != 0 && neighborAvg > 1:
			ctx += 12
			if neighborAvg > 3 {
				ctx += 12
			}
		case flag&1 == 0 && flag == 2 && neighborAvg > 2:
			ctx += 12
		default:
			if s.runMetric > 4 {
				ctx += 36
			}
		}

		sym, d, err := s.decodeDistance(rc, ctx)
		if err != nil {
			return err
		}
		s.updateStats(curSym, sym, prevAvg, &w, &sum)

		newPos := pos + 1 + int32(d)
		i := 1
		for newPos >= nextPos[i] {
			if i >= 256 {
				return errors.New("ybs: corrupt DC stream (bubble overflow)")
			}
			nextPos[i-1] = nextPos[i]
			nextSym[i-1] = nextSym[i]
			newPos++
			i++
		}
		if newPos >= 0 {
			return fmt.Errorf("ybs: corrupt DC stream (next pos %d >= 0)", newPos)
		}
		nextPos[i-1] = newPos
		nextSym[i-1] = curSym
		curSym = nextSym[0]
		nextStop = nextPos[1] - 1
	}

	return nil
}

// decodeSubBlock decodes a single sub-block into dst (0x6a00..0x6f81).
func (s *dcState) decodeSubBlock(br *lsbReader, hdr archiveHeader, sb subBlockDesc, dst, tmp []byte) error {
	subSize := sb.size
	subBits := bitLen32(subSize)

	var stored bool
	var primaryIdx uint32
	if !hdr.skipBWT {
		st, err := br.readBits(1)
		if err != nil {
			return err
		}
		stored = st != 0
		if !stored {
			primaryIdx, err = br.readBits(subBits)
			if err != nil {
				return err
			}
		}
	}
	br.resetBits()

	var freq [256]uint32
	freqDecoded := false

	if !hdr.rawEntropy && !stored {
		rc, err := newRangeDecoder(br)
		if err != nil {
			return err
		}
		freq, err = rc.decodeFreqs(subSize)
		if err != nil {
			return err
		}
		freqDecoded = true
		target := tmp
		if hdr.skipBWT {
			target = dst
		}
		if err := s.decodeDC(rc, freq, target); err != nil {
			return err
		}
	}

	if hdr.skipBWT || stored {
		if hdr.rawEntropy || stored {
			raw, err := br.readBytes(int(subSize))
			if err != nil {
				return err
			}
			copy(dst, raw)
		}
		return nil
	}

	// BWT path (!hdr.skipBWT && !stored).
	if hdr.rawEntropy {
		raw, err := br.readBytes(int(subSize))
		if err != nil {
			return err
		}
		copy(tmp, raw)
	}
	if !freqDecoded {
		for _, b := range tmp {
			freq[b]++
		}
	}
	if primaryIdx >= subSize {
		return fmt.Errorf("ybs: invalid BWT primary index %d >= %d", primaryIdx, subSize)
	}
	inverseBWT(tmp, dst, freq, primaryIdx, sb.bwtRev)
	return nil
}

// inverseBWT performs YBS's suffix-array inverse BWT (0x6da7..0x6f3b).
func inverseBWT(src, dst []byte, freq [256]uint32, primaryIdx uint32, bwtRev bool) {
	n := uint32(len(src))
	if n == 0 {
		return
	}
	var cum [256]uint32
	var acc uint32
	for i := 0; i < 256; i++ {
		cum[i] = acc
		acc += freq[i]
	}

	link := make([]uint32, n)
	if bwtRev {
		// FL-mapping: process primaryIdx first, then 0..primaryIdx-1, then primaryIdx+1..n-1.
		b := src[primaryIdx]
		link[cum[b]] = primaryIdx
		cum[b]++
		for i := uint32(0); i < primaryIdx; i++ {
			b = src[i]
			link[cum[b]] = i
			cum[b]++
		}
		for i := primaryIdx + 1; i < n; i++ {
			b = src[i]
			link[cum[b]] = i
			cum[b]++
		}
		p := primaryIdx
		for k := uint32(0); k < n; k++ {
			p = link[p]
			dst[k] = src[p]
		}
	} else {
		// LF-mapping: process primaryIdx first, then 0..primaryIdx-1, then primaryIdx+1..n-1.
		b := src[primaryIdx]
		link[primaryIdx] = cum[b]
		cum[b]++
		for i := uint32(0); i < primaryIdx; i++ {
			b = src[i]
			link[i] = cum[b]
			cum[b]++
		}
		for i := primaryIdx + 1; i < n; i++ {
			b = src[i]
			link[i] = cum[b]
			cum[b]++
		}
		p := primaryIdx
		for k := uint32(0); k < n; k++ {
			dst[k] = src[p]
			p = link[p]
		}
	}
}

// initModelFreqs contains the 48 initial Distance Coding context frequency tables
// extracted verbatim from YBS 0.03f in 0x1b378 lookup order (n=24, total=2048 over
// 0..24, inc=3, freqs[24]=freqs[25]=1).
var initModelFreqs = [48][26]uint32{
	{1112, 424, 320, 130, 35, 5, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{809, 410, 347, 273, 117, 53, 11, 6, 4, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{566, 310, 387, 342, 238, 115, 44, 19, 5, 4, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{335, 235, 286, 332, 354, 271, 133, 63, 14, 8, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{212, 164, 229, 320, 383, 321, 237, 109, 38, 13, 5, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{152, 109, 200, 251, 294, 349, 294, 222, 101, 46, 9, 7, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{135, 82, 109, 181, 225, 308, 303, 280, 239, 104, 32, 21, 10, 5, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{98, 78, 103, 120, 176, 227, 278, 298, 272, 195, 112, 45, 19, 11, 5, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{101, 57, 77, 104, 129, 185, 252, 279, 280, 240, 170, 76, 50, 16, 12, 7, 4, 2, 1, 1, 1, 1, 1, 1, 1, 1},
	{68, 45, 70, 82, 124, 175, 189, 230, 273, 239, 212, 175, 89, 35, 22, 7, 4, 2, 1, 1, 1, 1, 1, 1, 1, 1},
	{53, 37, 49, 66, 76, 137, 148, 171, 206, 265, 284, 219, 158, 95, 43, 16, 10, 7, 2, 1, 1, 1, 1, 1, 1, 1},
	{51, 36, 47, 50, 64, 94, 80, 141, 160, 181, 219, 220, 229, 180, 110, 86, 51, 25, 12, 7, 1, 1, 1, 1, 1, 1},
	{1483, 279, 170, 60, 17, 7, 5, 4, 1, 6, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{1213, 331, 263, 114, 58, 26, 19, 3, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{891, 349, 268, 189, 136, 98, 48, 24, 14, 7, 5, 4, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{663, 227, 268, 233, 239, 183, 110, 56, 22, 12, 12, 4, 4, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{498, 181, 227, 258, 246, 215, 170, 121, 63, 26, 14, 10, 3, 4, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{403, 183, 186, 216, 246, 240, 192, 145, 104, 49, 43, 17, 7, 5, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{364, 161, 186, 174, 217, 212, 198, 171, 136, 89, 60, 40, 13, 12, 4, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{271, 156, 160, 161, 180, 202, 166, 197, 177, 127, 107, 65, 26, 19, 16, 6, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1},
	{244, 134, 123, 162, 160, 152, 167, 186, 187, 185, 121, 105, 48, 38, 12, 11, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1},
	{210, 79, 129, 132, 121, 124, 126, 160, 205, 174, 176, 166, 113, 65, 34, 15, 10, 1, 2, 1, 1, 1, 1, 1, 1, 1},
	{240, 80, 106, 113, 97, 135, 132, 130, 151, 130, 135, 185, 194, 101, 44, 35, 27, 6, 1, 1, 1, 1, 1, 1, 1, 1},
	{172, 89, 72, 91, 70, 72, 84, 94, 112, 165, 120, 187, 220, 204, 131, 75, 44, 28, 11, 2, 1, 1, 1, 1, 1, 1},
	{1705, 181, 76, 28, 12, 12, 9, 5, 2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{1543, 189, 116, 77, 39, 16, 16, 13, 10, 9, 3, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{1293, 226, 150, 111, 113, 49, 44, 18, 11, 7, 6, 4, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{1078, 209, 162, 155, 128, 106, 70, 47, 27, 23, 11, 13, 4, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{895, 208, 169, 171, 165, 148, 98, 60, 41, 33, 28, 10, 3, 5, 3, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{855, 172, 153, 151, 149, 115, 129, 99, 98, 51, 40, 12, 6, 3, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{709, 194, 159, 153, 138, 132, 127, 139, 106, 73, 46, 32, 19, 6, 4, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{621, 167, 160, 141, 161, 119, 129, 132, 124, 100, 83, 42, 26, 14, 14, 5, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{503, 162, 159, 153, 128, 117, 125, 156, 126, 131, 109, 76, 47, 20, 11, 9, 6, 2, 2, 1, 1, 1, 1, 1, 1, 1},
	{470, 122, 138, 122, 116, 141, 98, 126, 108, 131, 135, 137, 94, 52, 28, 13, 5, 3, 3, 1, 1, 1, 1, 1, 1, 1},
	{428, 139, 155, 141, 118, 97, 97, 88, 115, 115, 100, 124, 136, 85, 52, 19, 16, 10, 7, 1, 1, 1, 1, 1, 1, 1},
	{365, 117, 110, 106, 114, 75, 52, 93, 63, 114, 137, 138, 138, 132, 110, 83, 36, 44, 11, 5, 1, 1, 1, 1, 1, 1},
	{976, 356, 232, 145, 51, 57, 64, 57, 34, 15, 18, 11, 5, 4, 4, 3, 3, 2, 2, 2, 2, 2, 1, 1, 1, 1},
	{811, 326, 317, 202, 99, 83, 49, 45, 34, 22, 19, 15, 9, 4, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{515, 307, 314, 265, 203, 131, 90, 61, 58, 39, 27, 8, 11, 8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{384, 201, 292, 290, 265, 239, 122, 88, 62, 28, 28, 19, 8, 5, 4, 1, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{288, 183, 249, 267, 290, 250, 186, 113, 83, 56, 28, 19, 16, 3, 3, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1},
	{221, 158, 214, 227, 257, 263, 211, 173, 132, 71, 47, 32, 18, 10, 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{217, 124, 152, 203, 220, 226, 229, 181, 172, 118, 91, 61, 25, 13, 5, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{178, 100, 123, 161, 177, 188, 222, 230, 204, 187, 127, 64, 37, 24, 10, 6, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	{152, 67, 134, 150, 178, 168, 192, 190, 198, 187, 150, 117, 80, 46, 11, 13, 6, 2, 1, 1, 1, 1, 1, 1, 1, 1},
	{148, 84, 86, 133, 133, 150, 138, 155, 167, 198, 194, 173, 131, 74, 41, 14, 9, 7, 7, 1, 1, 1, 1, 1, 1, 1},
	{102, 44, 97, 112, 112, 133, 158, 122, 224, 144, 168, 217, 160, 73, 76, 20, 55, 20, 2, 2, 2, 2, 1, 1, 1, 1},
	{112, 33, 71, 89, 93, 84, 91, 111, 87, 127, 109, 156, 178, 176, 134, 150, 84, 35, 42, 67, 10, 6, 1, 1, 1, 1},
}

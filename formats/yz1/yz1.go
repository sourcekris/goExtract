// Package yz1 implements native extraction for DeepFreezer / Yamazaki Zipper (.yz1)
// archives ("yz01" header, static Huffman coding over 5-bit code depths, and
// Yamazaki's order-1 context-indexed LZ77 dictionary codec).
package yz1

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic           = "yz01"
	headerSize      = 20
	mainSymCount    = 768 // 256 (pos+len) + 256 (pos+reused len) + 256 literals
	lenSymCount     = 128 // 0..126 direct lengths + 127 escape for variable-bit length
	ringSlots       = 256
	huffTableBytes  = (mainSymCount + lenSymCount) * 5 / 8 // 560 bytes
	maxFileCount    = 100000
	maxDirBlockSize = 32 * 1024 * 1024
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for DeepFreezer / Yamazaki Zipper (.yz1) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "yz1" }
func (f *Format) Name() string         { return "DeepFreezer / Yamazaki Zipper" }
func (f *Format) Extensions() []string { return []string{"yz1"} }
func (f *Format) Headerless() bool     { return false }

// bitReader implements DeepFreezer's MSB-first 32-bit lookahead shift register,
// streaming buffered chunks from an io.ReaderAt so Probe and List only touch
// the Huffman tables and compressed directory block.
type bitReader struct {
	r      io.ReaderAt
	off    int64
	end    int64
	buf    [4096]byte
	bufPos int
	bufLen int
	bitBuf uint32
	nBits  uint8
	window uint32
}

func newBitReader(r io.ReaderAt, start, end int64) *bitReader {
	return &bitReader{r: r, off: start, end: end}
}

func (b *bitReader) nextByte() byte {
	if b.bufPos >= b.bufLen {
		if b.off >= b.end {
			return 0
		}
		want := int64(len(b.buf))
		if rem := b.end - b.off; rem < want {
			want = rem
		}
		n, _ := b.r.ReadAt(b.buf[:want], b.off)
		if n <= 0 {
			b.off = b.end
			return 0
		}
		b.off += int64(n)
		b.bufPos = 0
		b.bufLen = n
	}
	v := b.buf[b.bufPos]
	b.bufPos++
	return v
}

func (b *bitReader) readSmall(n int) {
	mask := uint32((1 << (n + 8)) - 1)
	if int(b.nBits) < n {
		nb := uint32(b.nextByte())
		v := ((b.bitBuf << b.nBits) | nb) << uint(n-int(b.nBits))
		b.bitBuf = v & mask
		b.nBits = uint8(int(b.nBits) - n + 8)
	} else {
		b.bitBuf = (b.bitBuf << uint(n)) & mask
		b.nBits -= uint8(n)
	}
	b.window = (b.window << uint(n)) | (b.bitBuf >> 8)
}

func (b *bitReader) readByte8() {
	nb := uint32(b.nextByte())
	v := ((b.bitBuf << b.nBits) | nb) << uint(8-int(b.nBits))
	b.bitBuf = v
	b.window = (b.window << 8) | (v >> 8)
}

// shift consumes n bits from the MSB of window, shifts in n fresh MSB-first bits
// from the input stream, and returns the updated 32-bit lookahead window.
func (b *bitReader) shift(n int) uint32 {
	for n > 0 {
		if n <= 7 {
			b.readSmall(n)
			break
		}
		b.readByte8()
		n -= 8
	}
	return b.window
}

type huffBuildNode struct {
	weight uint32
	sym    int16
	next   int16
}

// buildHuffCodes mirrors yzdec's 0x40293e bottom-up code builder from 5-bit weights.
func buildHuffCodes(weights []uint32) ([]uint32, []uint16) {
	n := len(weights)
	nodes := make([]huffBuildNode, n)
	for i := 0; i < n; i++ {
		nodes[i] = huffBuildNode{
			weight: weights[i],
			sym:    int16(i),
			next:   -1,
		}
	}
	codes := make([]uint32, n)
	bitLens := make([]uint16, n)

	// Sort ascending by (weight, sym) — matches qsort comparator at 0x402b02.
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].weight != nodes[j].weight {
			return nodes[i].weight < nodes[j].weight
		}
		return uint16(nodes[i].sym) < uint16(nodes[j].sym)
	})

	for bx := n - 2; bx >= 0; bx-- {
		// Left subtree (nodes[bx]): prepend bit 0.
		s := nodes[bx].sym
		bitLens[s]++
		codes[s] >>= 1
		for nxt := nodes[bx].next; nxt != -1; nxt = nodes[nxt].next {
			ls := nodes[nxt].sym
			bitLens[ls]++
			codes[ls] >>= 1
		}

		// Right subtree (nodes[bx+1]): prepend bit 1.
		s = nodes[bx+1].sym
		bitLens[s]++
		codes[s] = (codes[s] >> 1) | 0x80000000
		for nxt := nodes[bx+1].next; nxt != -1; nxt = nodes[nxt].next {
			rs := nodes[nxt].sym
			bitLens[rs]++
			codes[rs] = (codes[rs] >> 1) | 0x80000000
		}

		// Decrement parent depth weight and append nodes[bx+1] to tail of nodes[bx].
		nodes[bx].weight--
		tail := bx
		for nodes[tail].next != -1 {
			tail = int(nodes[tail].next)
		}
		nodes[tail].next = int16(bx + 1)

		// Insertion-sort merged node leftwards (unsigned weight <= existing weight).
		merged := nodes[bx]
		j := bx - 1
		for j >= 0 && merged.weight <= nodes[j].weight {
			nodes[j+1] = nodes[j]
			j--
		}
		nodes[j+1] = merged
	}
	return codes, bitLens
}

type mainDecodeEntry struct {
	code   uint32
	bitLen uint16
	sym    uint16
}

type yzDecoder struct {
	br *bitReader

	// Main Huffman decoder (768 symbols, 12-bit fast lookup table).
	mainTable [mainSymCount]mainDecodeEntry
	mainLUT   [4096]uint16

	// Length Huffman decoder (128 symbols, direct table).
	lenCodes [lenSymCount]uint32
	lenBits  [lenSymCount]uint16

	// Order-1 context-indexed dictionary ring buffers (reset per chunk).
	posTable [256 * ringSlots]int // stores offset+1 (0 == empty)
	lenTable [256 * ringSlots]int
	cursor   [256]uint16
	count    [256]uint16
}

func newYZDecoder(r io.ReaderAt, start, end int64) (*yzDecoder, error) {
	if end-start < huffTableBytes {
		return nil, fmt.Errorf("yz1: compressed stream too short for Huffman tables")
	}
	d := &yzDecoder{
		br: newBitReader(r, start, end),
	}

	// Prime 32-bit lookahead window.
	w := d.br.shift(32)

	mainWeights := make([]uint32, mainSymCount)
	for i := 0; i < mainSymCount; i++ {
		mainWeights[i] = w >> 27
		w = d.br.shift(5)
	}
	lenWeights := make([]uint32, lenSymCount)
	for i := 0; i < lenSymCount; i++ {
		lenWeights[i] = w >> 27
		w = d.br.shift(5)
	}

	mainCodes, mainBitLens := buildHuffCodes(mainWeights)
	lenCodes, lenBitLens := buildHuffCodes(lenWeights)
	copy(d.lenCodes[:], lenCodes)
	copy(d.lenBits[:], lenBitLens)

	for i := 0; i < mainSymCount; i++ {
		d.mainTable[i] = mainDecodeEntry{
			code:   mainCodes[i],
			bitLen: mainBitLens[i],
			sym:    uint16(i),
		}
	}
	// Sort ascending by (code, (sym<<16)|bitLen) — matches comparator at 0x402b21.
	sort.Slice(d.mainTable[:], func(i, j int) bool {
		if d.mainTable[i].code != d.mainTable[j].code {
			return d.mainTable[i].code < d.mainTable[j].code
		}
		ki := uint32(d.mainTable[i].sym)<<16 | uint32(d.mainTable[i].bitLen)
		kj := uint32(d.mainTable[j].sym)<<16 | uint32(d.mainTable[j].bitLen)
		return ki < kj
	})

	for i := range d.mainLUT {
		d.mainLUT[i] = 0xFFFF
	}
	for i := mainSymCount - 1; i >= 1; i-- {
		d.mainLUT[d.mainTable[i].code>>20] = uint16(i)
	}
	d.mainLUT[0] = 0
	for i := 1; i < len(d.mainLUT); i++ {
		if d.mainLUT[i] == 0xFFFF {
			d.mainLUT[i] = d.mainLUT[i-1]
		}
	}

	return d, nil
}

func (d *yzDecoder) decodeMain() (uint16, error) {
	w := d.br.window
	idx := int(d.mainLUT[w>>20])
	if idx < mainSymCount && d.mainTable[idx].bitLen < 12 {
		bl := int(d.mainTable[idx].bitLen)
		if bl == 0 {
			return 0, fmt.Errorf("yz1: invalid zero-length Huffman code")
		}
		d.br.shift(bl)
		return d.mainTable[idx].sym, nil
	}
	for idx < mainSymCount {
		bl := int(d.mainTable[idx].bitLen)
		if bl > 0 && bl <= 32 {
			shift := uint(32 - bl)
			if (w >> shift) == (d.mainTable[idx].code >> shift) {
				d.br.shift(bl)
				return d.mainTable[idx].sym, nil
			}
		}
		idx++
	}
	return 0, fmt.Errorf("yz1: invalid Huffman symbol in main stream")
}

func (d *yzDecoder) decodeLength() (int, error) {
	w := d.br.window
	for sym := 0; sym < lenSymCount-1; sym++ {
		bl := int(d.lenBits[sym])
		if bl > 0 && bl <= 32 {
			shift := uint(32 - bl)
			if (w >> shift) == (d.lenCodes[sym] >> shift) {
				d.br.shift(bl)
				return sym, nil
			}
		}
	}
	// Escape symbol 127: 5-bit bit-width (+1), followed by raw length value.
	escBL := int(d.lenBits[lenSymCount-1])
	if escBL > 0 && escBL <= 32 {
		shift := uint(32 - escBL)
		if (w >> shift) == (d.lenCodes[lenSymCount-1] >> shift) {
			w = d.br.shift(escBL)
			nBits := int(w>>27) + 1
			w = d.br.shift(5)
			val := int(w >> uint(32-nBits))
			d.br.shift(nBits)
			if val < 0 {
				return 0, fmt.Errorf("yz1: negative escape match length")
			}
			return val, nil
		}
	}
	return 0, fmt.Errorf("yz1: invalid Huffman symbol in length stream")
}

// decodeChunk resets the per-byte ring buffers and decodes chunkSize bytes from
// the ongoing bitstream (preserving bitstream position and Huffman tables).
func (d *yzDecoder) decodeChunk(chunkSize int) ([]byte, error) {
	if chunkSize == 0 {
		return nil, nil
	}
	d.posTable = [256 * ringSlots]int{}
	d.lenTable = [256 * ringSlots]int{}
	d.cursor = [256]uint16{}
	d.count = [256]uint16{}

	out := make([]byte, chunkSize)
	outPos := 0
	prevPos := 0

	for outPos < chunkSize {
		sym, err := d.decodeMain()
		if err != nil {
			return nil, err
		}

		matchLen := 1
		if sym >= 2*ringSlots {
			// Literal byte: sym - 512.
			out[outPos] = byte(sym - 2*ringSlots)
			outPos++
		} else {
			if outPos == 0 {
				return nil, fmt.Errorf("yz1: backreference before first output byte")
			}
			prevByte := int(out[prevPos])
			base := prevByte * ringSlots
			curSlot := int(d.cursor[prevByte])

			var srcPos int
			if sym < ringSlots {
				// Backreference with explicit length (+2).
				l, err := d.decodeLength()
				if err != nil {
					return nil, err
				}
				matchLen = l + 2
				slot := (curSlot + int(sym)) % ringSlots
				srcPos = d.posTable[base+slot]
			} else {
				// Backreference reusing stored match length and rescuing oldest slot.
				slot := (curSlot + int(sym)) % ringSlots
				matchLen = d.lenTable[base+slot]
				srcPos = d.posTable[base+slot]
				if oldest := d.posTable[base+curSlot]; oldest != 0 {
					d.posTable[base+slot] = oldest
					d.lenTable[base+slot] = d.lenTable[base+curSlot]
				}
			}

			if matchLen <= 0 || outPos+matchLen > chunkSize {
				return nil, fmt.Errorf("yz1: match length %d exceeds chunk bounds (%d / %d)", matchLen, outPos, chunkSize)
			}
			if srcPos <= 0 || srcPos >= outPos || srcPos+matchLen > chunkSize {
				return nil, fmt.Errorf("yz1: invalid backreference source offset %d", srcPos)
			}
			for i := 0; i < matchLen; i++ {
				out[outPos+i] = out[srcPos+i]
			}
			outPos += matchLen
		}

		if prevPos < outPos-1 {
			b := int(out[prevPos])
			c := d.cursor[b]
			idx := b*ringSlots + int(c)
			d.posTable[idx] = prevPos + 1
			d.lenTable[idx] = matchLen
			c++
			if c > d.count[b] {
				d.count[b] = c
			}
			d.cursor[b] = c % ringSlots
			prevPos = outPos - 1
		}
	}
	return out, nil
}

// normalizeYZPath converts DOS path separators to '/' without splitting Shift-JIS
// 2-byte characters whose trail byte happens to be 0x5C ('\').
func normalizeYZPath(raw []byte) string {
	buf := make([]byte, len(raw))
	copy(buf, raw)
	for i := 0; i < len(buf); i++ {
		hi := buf[i] & 0xF0
		if hi == 0x80 || hi == 0x90 || hi == 0xE0 {
			i++ // skip Shift-JIS trail byte
			continue
		}
		if buf[i] == '\\' {
			buf[i] = '/'
		}
	}
	return string(buf)
}

type fileMeta struct {
	name    string
	size    int64
	modTime time.Time
}

type parsedArchive struct {
	version      string
	encrypted    bool
	totalSize    int64
	dirBlockSize int64
	maxFileSize  int64
	files        []fileMeta
	dec          *yzDecoder
}

func parseHeader(r io.ReaderAt, size int64) (*parsedArchive, error) {
	if size < headerSize {
		return nil, fmt.Errorf("yz1: file too short")
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != magic {
		return nil, fmt.Errorf("yz1: invalid magic")
	}

	totalSize := int64(binary.BigEndian.Uint32(hdr[8:12]))
	dirBlockSize := int64(binary.BigEndian.Uint32(hdr[12:16]))
	fileCount := int(binary.BigEndian.Uint32(hdr[16:20]))
	encrypted := ((hdr[6] >> 2) & 1) == 1

	if fileCount <= 0 || fileCount > maxFileCount {
		return nil, fmt.Errorf("yz1: invalid file count %d", fileCount)
	}
	if dirBlockSize < int64(fileCount)*8 || dirBlockSize > maxDirBlockSize {
		return nil, fmt.Errorf("yz1: invalid directory block size %d", dirBlockSize)
	}
	if totalSize < dirBlockSize {
		return nil, fmt.Errorf("yz1: total size %d smaller than directory block %d", totalSize, dirBlockSize)
	}

	pa := &parsedArchive{
		version:      string(hdr[4:8]),
		encrypted:    encrypted,
		totalSize:    totalSize,
		dirBlockSize: dirBlockSize,
	}
	if encrypted {
		return pa, nil
	}

	if size < headerSize+huffTableBytes {
		return nil, fmt.Errorf("yz1: truncated archive stream")
	}
	dec, err := newYZDecoder(r, headerSize, size)
	if err != nil {
		return nil, err
	}
	dirBlock, err := dec.decodeChunk(int(dirBlockSize))
	if err != nil {
		return nil, fmt.Errorf("yz1: directory decode failed: %w", err)
	}

	files := make([]fileMeta, fileCount)
	namePos := fileCount * 8
	var sumSizes int64
	var maxFileSize int64

	for i := 0; i < fileCount; i++ {
		fSize := int64(binary.BigEndian.Uint32(dirBlock[i*4 : i*4+4]))
		fTime := binary.BigEndian.Uint32(dirBlock[fileCount*4+i*4 : fileCount*4+i*4+4])

		if _, err := archiveutil.CheckOutputSize(fSize, 0); err != nil {
			return nil, fmt.Errorf("yz1: %w", err)
		}
		sumSizes += fSize
		if fSize > maxFileSize {
			maxFileSize = fSize
		}

		// Read NUL-terminated path.
		if namePos >= len(dirBlock) {
			return nil, fmt.Errorf("yz1: truncated filename table at entry %d", i)
		}
		end := bytes.IndexByte(dirBlock[namePos:], 0)
		if end < 0 {
			return nil, fmt.Errorf("yz1: unterminated filename at entry %d", i)
		}
		norm := normalizeYZPath(dirBlock[namePos : namePos+end])
		namePos += end + 1

		clean, err := archiveutil.CleanName([]byte(norm))
		if err != nil || clean == "" {
			return nil, fmt.Errorf("yz1: invalid entry name %q", norm)
		}

		var modTime time.Time
		if fTime != 0 {
			modTime = time.Unix(int64(fTime), 0).UTC()
		}
		files[i] = fileMeta{
			name:    clean,
			size:    fSize,
			modTime: modTime,
		}
	}

	if sumSizes != totalSize-dirBlockSize {
		return nil, fmt.Errorf("yz1: total payload size mismatch (sum=%d, header=%d)", sumSizes, totalSize-dirBlockSize)
	}

	pa.maxFileSize = maxFileSize
	pa.files = files
	pa.dec = dec
	return pa, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	pa, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "YZ1"
	if len(pa.version) >= 2 && pa.version[0] >= '0' && pa.version[0] <= '9' && pa.version[1] >= '0' && pa.version[1] <= '9' {
		variant = fmt.Sprintf("YZ1 v1.%s", pa.version[:2])
	}
	if pa.encrypted {
		variant += " (Encrypted)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	pa, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	if pa.encrypted {
		return nil, fmt.Errorf("yz1: password-encrypted archives are not supported")
	}
	out := make([]format.Entry, len(pa.files))
	for i, fm := range pa.files {
		out[i] = format.Entry{
			Name:    fm.name,
			Size:    fm.size,
			ModTime: fm.modTime,
			Method:  "YZ1",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	pa, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if pa.encrypted {
		return fmt.Errorf("yz1: password-encrypted archives are not supported")
	}

	// DeepFreezer groups consecutive files into solid chunks whose combined size
	// does not exceed maxFileSize, resetting the LZ ring buffers for each chunk
	// while continuing on the same bitstream and Huffman tables.
	i := 0
	for i < len(pa.files) {
		start := i
		var chunkSize int64
		for i < len(pa.files) && chunkSize+pa.files[i].size <= pa.maxFileSize {
			chunkSize += pa.files[i].size
			i++
		}
		if _, err := archiveutil.CheckOutputSize(chunkSize, 0); err != nil {
			return fmt.Errorf("yz1: %w", err)
		}
		chunk, err := pa.dec.decodeChunk(int(chunkSize))
		if err != nil {
			return fmt.Errorf("yz1: chunk decode failed at entry %d: %w", start, err)
		}

		var off int64
		for j := start; j < i; j++ {
			fm := pa.files[j]
			payload := chunk[off : off+fm.size]
			off += fm.size
			if err := sink.WriteEntry(format.Entry{
				Name:    fm.name,
				Size:    fm.size,
				ModTime: fm.modTime,
				Method:  "YZ1",
			}, bytes.NewReader(payload)); err != nil {
				return err
			}
		}
	}
	return nil
}

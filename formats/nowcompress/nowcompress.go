// Package nowcompress implements extraction for Now Compress Macintosh archives.
package nowcompress

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Now Compress archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "nowcompress" }
func (f *Format) Name() string         { return "Now Compress" }
func (f *Format) Extensions() []string { return []string{} }
func (f *Format) Headerless() bool     { return false }

type ncEntry struct {
	name        string
	isDir       bool
	isRsrc      bool
	size        int64
	compSize    int64
	modTime     time.Time
	solidOffset int64
}

type ncArchive struct {
	entries    []ncEntry
	fileStarts []uint32
	totalSolid int64
}

func checkHeader(r io.ReaderAt, size int64) (uint32, error) {
	if size < 134 {
		return 0, fmt.Errorf("nowcompress: file too short")
	}
	var hdr [134]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, err
	}
	if hdr[0] != 0x00 || hdr[1] != 0x02 {
		return 0, fmt.Errorf("nowcompress: invalid magic")
	}
	numFiles := binary.BigEndian.Uint32(hdr[8:12])
	if numFiles == 0 || numFiles > 0xFFFF {
		return 0, fmt.Errorf("nowcompress: invalid entry count %d", numFiles)
	}
	nameLen := int(hdr[24])
	if nameLen == 0 || nameLen > 31 {
		return 0, fmt.Errorf("nowcompress: invalid first name length %d", nameLen)
	}
	for i := 0; i < nameLen; i++ {
		if hdr[25+i] < 32 {
			return 0, fmt.Errorf("nowcompress: invalid char in first name")
		}
	}
	var sum uint32
	for i := 24; i < 130; i++ {
		sum += uint32(hdr[i])
	}
	wantSum := binary.BigEndian.Uint32(hdr[130:134])
	if sum != wantSum {
		return 0, fmt.Errorf("nowcompress: first entry checksum mismatch")
	}
	return numFiles, nil
}

func parseArchive(r io.ReaderAt, size int64) (*ncArchive, error) {
	totalEntries, err := checkHeader(r, size)
	if err != nil {
		return nil, err
	}
	if 24+int64(totalEntries)*110 > size {
		return nil, fmt.Errorf("nowcompress: directory truncated")
	}

	dirBuf := make([]byte, int(totalEntries)*110)
	if _, err := r.ReadAt(dirBuf, 24); err != nil {
		return nil, err
	}

	arch := &ncArchive{}
	curr := 0
	var solidOffset int64

	var walk func(parent string, count int, depth int) error
	walk = func(parent string, count int, depth int) error {
		if depth > 64 {
			return fmt.Errorf("nowcompress: directory nesting too deep")
		}
		for i := 0; i < count && curr < int(totalEntries); i++ {
			rec := dirBuf[curr*110 : (curr+1)*110]
			curr++

			var sum uint32
			for k := 0; k < 106; k++ {
				sum += uint32(rec[k])
			}
			if sum != binary.BigEndian.Uint32(rec[106:110]) {
				return fmt.Errorf("nowcompress: directory entry %d checksum mismatch", curr-1)
			}

			nameLen := int(rec[0])
			if nameLen > 31 {
				nameLen = 31
			}
			rawName := strings.ReplaceAll(string(rec[1:1+nameLen]), ":", "/")
			rawName = strings.TrimSpace(rawName)
			if rawName == "" {
				rawName = fmt.Sprintf("entry_%03d", curr-1)
			}
			fullPath := rawName
			if parent != "" {
				fullPath = path.Join(parent, rawName)
			}

			flags := binary.BigEndian.Uint16(rec[36:38])
			modTime := archtime.FromMac1904(binary.BigEndian.Uint32(rec[58:62]))
			numDirEntries := int(binary.BigEndian.Uint16(rec[82:84]))
			dataSize := int64(binary.BigEndian.Uint32(rec[86:90]))
			rsrcSize := int64(binary.BigEndian.Uint32(rec[90:94]))
			dataStart := binary.BigEndian.Uint32(rec[98:102])
			dataEnd := binary.BigEndian.Uint32(rec[102:106])

			if flags&0x10 != 0 {
				arch.entries = append(arch.entries, ncEntry{
					name:    fullPath,
					isDir:   true,
					modTime: modTime,
				})
				if err := walk(fullPath, numDirEntries, depth+1); err != nil {
					return err
				}
				continue
			}

			if _, err := archiveutil.CheckOutputSize(dataSize+rsrcSize, 0); err != nil {
				return fmt.Errorf("nowcompress: %w", err)
			}
			arch.fileStarts = append(arch.fileStarts, dataStart)

			var compTotal int64
			if dataEnd >= dataStart {
				compTotal = int64(dataEnd - dataStart)
			}
			totSize := dataSize + rsrcSize

			if rsrcSize > 0 {
				cSz := int64(0)
				if totSize > 0 {
					cSz = compTotal * rsrcSize / totSize
				}
				arch.entries = append(arch.entries, ncEntry{
					name:        fullPath + ".rsrc",
					isRsrc:      true,
					size:        rsrcSize,
					compSize:    cSz,
					modTime:     modTime,
					solidOffset: solidOffset,
				})
				solidOffset += rsrcSize
			}
			if dataSize > 0 || rsrcSize == 0 {
				cSz := int64(0)
				if totSize > 0 {
					cSz = compTotal * dataSize / totSize
				}
				arch.entries = append(arch.entries, ncEntry{
					name:        fullPath,
					size:        dataSize,
					compSize:    cSz,
					modTime:     modTime,
					solidOffset: solidOffset,
				})
				solidOffset += dataSize
			}
		}
		return nil
	}

	if err := walk("", int(totalEntries), 0); err != nil {
		return nil, err
	}
	arch.totalSolid = solidOffset
	return arch, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := checkHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Now Compress",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arch, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arch.entries))
	for i, e := range arch.entries {
		m := "Now Compress"
		if e.isDir {
			m = ""
		}
		out[i] = format.Entry{
			Name:           e.name,
			IsDir:          e.isDir,
			Size:           e.size,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         m,
		}
	}
	return out, nil
}

// --- Solid stream decoder ---

type ncBlock struct {
	offset uint32
	length uint32
	flags  uint32
}

type prefixNode struct {
	left, right int // negative => -(sym + 1), 0 => unset
}

type prefixCode struct {
	nodes  []prefixNode
	single bool
	sym    int
}

// buildCanonicalPrefix builds an MSB-first canonical Huffman tree (shortest codes are zeros).
func buildCanonicalPrefix(lengths []int, maxLen int) (*prefixCode, error) {
	if maxLen > 31 {
		maxLen = 31
	}
	var count [32]int
	nonZero := 0
	lastSym := 0
	for s, l := range lengths {
		if l < 0 || l > maxLen {
			return nil, fmt.Errorf("nowcompress: invalid code length %d", l)
		}
		if l > 0 {
			count[l]++
			nonZero++
			lastSym = s
		}
	}
	if nonZero == 0 {
		return nil, fmt.Errorf("nowcompress: empty prefix code")
	}
	if nonZero == 1 {
		return &prefixCode{single: true, sym: lastSym}, nil
	}

	var nextCode [32]uint32
	var code uint32
	for bits := 1; bits <= maxLen; bits++ {
		code = (code + uint32(count[bits-1])) << 1
		nextCode[bits] = code
	}

	pc := &prefixCode{nodes: make([]prefixNode, 1)}
	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		c := nextCode[l]
		nextCode[l]++
		node := 0
		for b := l - 1; b >= 0; b-- {
			bit := (c >> uint(b)) & 1
			if b == 0 {
				if bit == 0 {
					pc.nodes[node].left = -(sym + 1)
				} else {
					pc.nodes[node].right = -(sym + 1)
				}
			} else {
				var next int
				if bit == 0 {
					next = pc.nodes[node].left
					if next == 0 {
						next = len(pc.nodes)
						pc.nodes = append(pc.nodes, prefixNode{})
						pc.nodes[node].left = next
					}
				} else {
					next = pc.nodes[node].right
					if next == 0 {
						next = len(pc.nodes)
						pc.nodes = append(pc.nodes, prefixNode{})
						pc.nodes[node].right = next
					}
				}
				if next < 0 {
					return nil, fmt.Errorf("nowcompress: prefix code collision")
				}
				node = next
			}
		}
	}
	return pc, nil
}

type msbSliceReader struct {
	data   []byte
	bitPos int
	maxBit int
}

func (b *msbSliceReader) readBit() (uint32, error) {
	if b.bitPos >= len(b.data)*8 {
		return 0, io.ErrUnexpectedEOF
	}
	v := (b.data[b.bitPos>>3] >> uint(7-(b.bitPos&7))) & 1
	b.bitPos++
	return uint32(v), nil
}

func (b *msbSliceReader) readBits(n int) (uint32, error) {
	var v uint32
	for i := 0; i < n; i++ {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		v = (v << 1) | bit
	}
	return v, nil
}

func (b *msbSliceReader) decode(pc *prefixCode) (int, error) {
	if pc.single {
		return pc.sym, nil
	}
	node := 0
	for {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		var next int
		if bit == 0 {
			next = pc.nodes[node].left
		} else {
			next = pc.nodes[node].right
		}
		if next < 0 {
			return -next - 1, nil
		}
		if next == 0 {
			return 0, fmt.Errorf("nowcompress: invalid huffman code")
		}
		node = next
	}
}

func readNibbleCode(src []byte, numEntries int) (*prefixCode, int, error) {
	half := numEntries / 2
	if half+1 > len(src) {
		return nil, 0, fmt.Errorf("nowcompress: truncated huffman lengths")
	}
	lengths := make([]int, numEntries)
	for i := 0; i < half; i++ {
		v := src[i]
		lengths[2*i] = int(v >> 4)
		lengths[2*i+1] = int(v & 0x0F)
	}
	pos := half
	extra := int(src[pos])
	pos++
	if pos+extra > len(src) {
		return nil, 0, fmt.Errorf("nowcompress: truncated huffman extra lengths")
	}
	for i := 0; i < extra; i++ {
		idx := int(src[pos])
		pos++
		if idx >= numEntries {
			return nil, 0, fmt.Errorf("nowcompress: extra length index %d >= %d", idx, numEntries)
		}
		lengths[idx] += 16
	}
	pc, err := buildCanonicalPrefix(lengths, 31)
	if err != nil {
		return nil, 0, err
	}
	return pc, pos, nil
}

func unpackHuffman(src []byte, maxOut int, numValues int) ([]byte, error) {
	if len(src) < 1 {
		return nil, fmt.Errorf("nowcompress: empty huffman block")
	}
	endBits := int(src[0])
	pc, consumed, err := readNibbleCode(src[1:], numValues)
	if err != nil {
		return nil, err
	}
	pos := 1 + consumed
	if pos&1 != 0 {
		pos++
	}
	if pos > len(src) {
		return nil, fmt.Errorf("nowcompress: huffman stream offset past end")
	}
	bitStream := src[pos:]
	numBits := len(bitStream) * 8
	if endBits != 0 {
		numBits -= 16 - endBits
	}
	if numBits < 0 {
		return nil, fmt.Errorf("nowcompress: invalid huffman bit count")
	}

	br := &msbSliceReader{data: bitStream, maxBit: numBits}
	out := make([]byte, 0, maxOut)
	for br.bitPos < numBits {
		if len(out) >= maxOut {
			return nil, fmt.Errorf("nowcompress: huffman output overflow")
		}
		sym, err := br.decode(pc)
		if err != nil {
			return nil, err
		}
		out = append(out, byte(sym))
	}
	if br.bitPos != numBits {
		return nil, fmt.Errorf("nowcompress: huffman trailing bit mismatch")
	}
	return out, nil
}

func unpackLZSS(src []byte, maxOut int) ([]byte, error) {
	if len(src) < 2 {
		return nil, fmt.Errorf("nowcompress: truncated LZSS block")
	}
	pos := 2
	out := make([]byte, 0, maxOut)
	var bits byte
	numBits := 0

	for pos < len(src) {
		if numBits == 0 {
			bits = src[pos]
			pos++
			numBits = 8
			if pos >= len(src) {
				return nil, fmt.Errorf("nowcompress: truncated LZSS payload")
			}
		}
		if bits&0x80 != 0 {
			if len(out) >= maxOut {
				return nil, fmt.Errorf("nowcompress: LZSS literal overflow")
			}
			out = append(out, src[pos])
			pos++
		} else {
			b1 := int(src[pos])
			pos++
			if pos >= len(src) {
				return nil, fmt.Errorf("nowcompress: truncated LZSS match")
			}
			b2 := int(src[pos])
			pos++
			offset := ((b1 & 0xF8) << 5) | b2
			length := b1 & 0x07
			if length == 0 {
				if pos >= len(src) {
					return nil, fmt.Errorf("nowcompress: truncated LZSS ext length")
				}
				length = int(src[pos])
				pos++
			}
			length += 2
			if offset == 0 || offset > len(out) {
				return nil, fmt.Errorf("nowcompress: invalid LZSS offset %d at %d", offset, len(out))
			}
			if len(out)+length > maxOut {
				return nil, fmt.Errorf("nowcompress: LZSS match overflow")
			}
			for i := 0; i < length; i++ {
				out = append(out, out[len(out)-offset])
			}
		}
		bits <<= 1
		numBits--
	}
	return out, nil
}

var (
	newLZSSLenExtra = [0x22]int{
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
	}
	newLZSSLenBase = [0x22]int{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x12, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28,
		0x30, 0x38, 0x40, 0x50, 0x60, 0x70, 0x80, 0xa0,
		0xc0, 0xe0,
	}
	newLZSSOffExtra = [0x38]int{
		0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4,
		5, 5, 5, 5, 8, 8, 8, 8,
		8, 8, 8, 8, 9, 9, 9, 9,
		10, 10, 10, 10, 11, 11, 11, 11,
		12, 12, 12, 12, 13, 13, 13, 13,
	}
	newLZSSOffBase = [0x38]int{
		0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007,
		0x0008, 0x000a, 0x000c, 0x000e, 0x0010, 0x0014, 0x0018, 0x001c,
		0x0020, 0x0028, 0x0030, 0x0038, 0x0040, 0x0050, 0x0060, 0x0070,
		0x0080, 0x00a0, 0x00c0, 0x00e0, 0x0100, 0x0200, 0x0300, 0x0400,
		0x0500, 0x0600, 0x0700, 0x0800, 0x0900, 0x0b00, 0x0d00, 0x0f00,
		0x1100, 0x1500, 0x1900, 0x1d00, 0x2100, 0x2900, 0x3100, 0x3900,
		0x4100, 0x5100, 0x6100, 0x7100, 0x8100, 0xa100, 0xc100, 0xe100,
	}
)

func unpackNewLZSS(src []byte, window []byte, maxOut int) ([]byte, error) {
	if len(src) < 4 {
		return nil, fmt.Errorf("nowcompress: truncated NewLZSS header")
	}
	hdrSize := int(binary.BigEndian.Uint16(src[0:2])) - 0x2F59
	endBits := int(src[3])
	if hdrSize <= 0 || 4+hdrSize > len(src) {
		return nil, fmt.Errorf("nowcompress: invalid NewLZSS header size %d", hdrSize)
	}
	hdr, err := unpackHuffman(src[4:4+hdrSize], 0x15A, 20)
	if err != nil {
		return nil, fmt.Errorf("nowcompress: NewLZSS header huffman: %w", err)
	}
	if len(hdr) != 0x15A {
		return nil, fmt.Errorf("nowcompress: NewLZSS header size %d != 0x15a", len(hdr))
	}

	pos := 4 + hdrSize
	if pos&1 != 0 {
		pos++
	}
	if pos > len(src) {
		return nil, fmt.Errorf("nowcompress: NewLZSS stream past end")
	}

	mainLens := make([]int, 0x122)
	for i := 0; i < 0x122; i++ {
		mainLens[i] = int(hdr[i])
	}
	mainCode, err := buildCanonicalPrefix(mainLens, 20)
	if err != nil {
		return nil, err
	}

	offLens := make([]int, 0x38)
	for i := 0; i < 0x38; i++ {
		if hdr[0x122+i] != 0 {
			offLens[i] = int(hdr[0x122+i]) - 2
		}
	}
	offCode, err := buildCanonicalPrefix(offLens, 20)
	if err != nil {
		return nil, err
	}

	bitStream := src[pos:]
	numBits := len(bitStream) * 8
	if endBits != 0 {
		numBits -= 16 - endBits
	}
	if numBits < 0 {
		return nil, fmt.Errorf("nowcompress: invalid NewLZSS bit count")
	}

	// Build contiguous buffer: [32 KiB window | decoded output]
	buf := make([]byte, len(window), len(window)+maxOut)
	copy(buf, window)
	baseLen := len(window)
	br := &msbSliceReader{data: bitStream, maxBit: numBits}

	for br.bitPos < numBits {
		sym, err := br.decode(mainCode)
		if err != nil {
			return nil, err
		}
		if sym < 0x100 {
			if len(buf)-baseLen >= maxOut {
				return nil, fmt.Errorf("nowcompress: NewLZSS literal overflow")
			}
			buf = append(buf, byte(sym))
		} else {
			lsel := sym - 0x100
			if lsel >= len(newLZSSLenBase) {
				return nil, fmt.Errorf("nowcompress: invalid NewLZSS length symbol %d", lsel)
			}
			length := newLZSSLenBase[lsel]
			if eb := newLZSSLenExtra[lsel]; eb > 0 {
				ex, err := br.readBits(eb)
				if err != nil {
					return nil, err
				}
				length += int(ex)
			}
			length += 2

			osel, err := br.decode(offCode)
			if err != nil {
				return nil, err
			}
			if osel >= len(newLZSSOffBase) {
				return nil, fmt.Errorf("nowcompress: invalid NewLZSS offset symbol %d", osel)
			}
			offset := newLZSSOffBase[osel]
			if eb := newLZSSOffExtra[osel]; eb > 0 {
				ex, err := br.readBits(eb)
				if err != nil {
					return nil, err
				}
				offset += int(ex)
			}
			if offset <= 0 || offset > len(buf) {
				return nil, fmt.Errorf("nowcompress: invalid NewLZSS offset %d at %d", offset, len(buf))
			}
			if len(buf)-baseLen+length > maxOut {
				return nil, fmt.Errorf("nowcompress: NewLZSS match overflow")
			}
			for i := 0; i < length; i++ {
				buf = append(buf, buf[len(buf)-offset])
			}
		}
	}
	return buf[baseLen:], nil
}

func sumU32(v uint32) uint32 {
	return (v >> 24) + ((v >> 16) & 0xff) + ((v >> 8) & 0xff) + (v & 0xff)
}

func sumU16(v uint16) uint32 {
	return uint32(v>>8) + uint32(v&0xff)
}

func parseFileBlockHeader(r io.ReaderAt, size int64, hdrOff, firstOff uint32, delta int32) ([]ncBlock, bool) {
	span := int64(firstOff) + int64(delta) - int64(hdrOff) - 4
	if span < 8 || span%8 != 0 {
		return nil, false
	}
	numEntries := int(span/8) - 1
	if numEntries < 0 || numEntries > 0x4000 {
		return nil, false
	}
	tableBytes := int64(numEntries)*8 + 8
	if int64(hdrOff)+4+tableBytes > size {
		return nil, false
	}
	buf := make([]byte, tableBytes)
	if _, err := r.ReadAt(buf, int64(hdrOff)+4); err != nil {
		return nil, false
	}

	var blocks []ncBlock
	lastOff := firstOff
	checksum := sumU32(firstOff)
	nextIsStart := true

	for i := 0; i < numEntries; i++ {
		off := i * 8
		flags := binary.BigEndian.Uint16(buf[off : off+2])
		padding := binary.BigEndian.Uint16(buf[off+2 : off+4])
		nextOff := binary.BigEndian.Uint32(buf[off+4 : off+8])

		checksum += sumU16(flags) + sumU16(padding) + sumU32(nextOff)
		if nextOff == lastOff {
			nextIsStart = true
			continue
		}
		if nextOff < lastOff || nextOff-lastOff < uint32(padding)+4 {
			return nil, false
		}
		fl := uint32(flags)
		if nextIsStart {
			fl |= 0x10000
		}
		blocks = append(blocks, ncBlock{
			offset: uint32(int64(lastOff) + int64(delta)),
			length: nextOff - lastOff - uint32(padding) - 4,
			flags:  fl,
		})
		lastOff = nextOff
		nextIsStart = false
	}

	tail := buf[numEntries*8:]
	for i := 0; i < 4; i++ {
		checksum += uint32(tail[i])
	}
	wantSum := binary.BigEndian.Uint32(tail[4:8])
	if checksum != wantSum {
		return nil, false
	}
	return blocks, true
}

func findHeaderDelta(r io.ReaderAt, size int64, hdrOff, firstOff uint32) int32 {
	if int64(hdrOff)+20 > size {
		return 0
	}
	var initBuf [16]byte
	if _, err := r.ReadAt(initBuf[:], int64(hdrOff)); err != nil {
		return 0
	}
	var checksum uint32
	for _, b := range initBuf {
		checksum += uint32(b)
	}
	pos := int64(hdrOff) + 16
	var chunk [8]byte
	for n := 2; n < 0x2000 && pos+4 <= size; n++ {
		if _, err := r.ReadAt(chunk[:4], pos); err != nil {
			break
		}
		if binary.BigEndian.Uint32(chunk[:4]) == checksum {
			return int32(int64(hdrOff) + int64(n)*8 + 4 - int64(firstOff))
		}
		for i := 0; i < 4; i++ {
			checksum += uint32(chunk[i])
		}
		if pos+8 > size {
			break
		}
		if _, err := r.ReadAt(chunk[4:8], pos+4); err != nil {
			break
		}
		for i := 4; i < 8; i++ {
			checksum += uint32(chunk[i])
		}
		pos += 8
	}
	return 0
}

func decodeSolidStream(r io.ReaderAt, size int64, fileStarts []uint32, totalOut int64) ([]byte, error) {
	if totalOut == 0 {
		return nil, nil
	}
	if _, err := archiveutil.CheckOutputSize(totalOut, 0); err != nil {
		return nil, fmt.Errorf("nowcompress: %w", err)
	}

	const maxBlockOut = 0x20000
	window := make([]byte, 0x8000)
	dictCache := make([]byte, 0x8000)

	var out bytes.Buffer
	out.Grow(int(totalOut))

	for _, hdrOff := range fileStarts {
		if int64(out.Len()) >= totalOut {
			break
		}
		if int64(hdrOff)+4 > size {
			return nil, fmt.Errorf("nowcompress: file header offset %d out of bounds", hdrOff)
		}
		var fBuf [4]byte
		if _, err := r.ReadAt(fBuf[:], int64(hdrOff)); err != nil {
			return nil, err
		}
		firstOff := binary.BigEndian.Uint32(fBuf[:])

		var blocks []ncBlock
		var ok bool
		if firstOff >= hdrOff+20 {
			blocks, ok = parseFileBlockHeader(r, size, hdrOff, firstOff, 0)
		}
		if !ok {
			delta := findHeaderDelta(r, size, hdrOff, firstOff)
			blocks, ok = parseFileBlockHeader(r, size, hdrOff, firstOff, delta)
			if !ok {
				return nil, fmt.Errorf("nowcompress: invalid block table at %d", hdrOff)
			}
		}

		for _, blk := range blocks {
			if blk.flags&0x10000 != 0 {
				copy(window, dictCache)
			}
			if int64(blk.offset)+int64(blk.length) > size || blk.length > 0x40000 {
				return nil, fmt.Errorf("nowcompress: block at %d len %d out of bounds", blk.offset, blk.length)
			}
			raw := make([]byte, blk.length)
			if _, err := r.ReadAt(raw, int64(blk.offset)); err != nil {
				return nil, err
			}

			var dec []byte
			var err error
			switch {
			case blk.flags&0x20 != 0:
				if blk.flags&0x1F != 0 {
					step1, err1 := unpackHuffman(raw, maxBlockOut, 0x100)
					if err1 != nil {
						return nil, err1
					}
					dec, err = unpackLZSS(step1, maxBlockOut)
				} else {
					dec, err = unpackHuffman(raw, maxBlockOut, 0x100)
				}
			case blk.flags&0x40 != 0:
				dec, err = unpackNewLZSS(raw, window, maxBlockOut)
			default:
				if blk.flags&0x1F != 0 {
					dec, err = unpackLZSS(raw, maxBlockOut)
				} else {
					dec = raw
				}
			}
			if err != nil {
				return nil, err
			}

			// Update 32 KiB sliding window.
			if len(dec) >= 0x8000 {
				copy(window, dec[len(dec)-0x8000:])
			} else {
				copy(window, window[len(dec):])
				copy(window[0x8000-len(dec):], dec)
			}
			if blk.flags&0x10000 != 0 {
				copy(dictCache, window)
			}

			out.Write(dec)
		}
	}

	res := out.Bytes()
	if int64(len(res)) < totalOut {
		return nil, fmt.Errorf("nowcompress: solid stream truncated (got %d, want %d)", len(res), totalOut)
	}
	return res[:totalOut], nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arch, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	solid, err := decodeSolidStream(r, size, arch.fileStarts, arch.totalSolid)
	if err != nil {
		return err
	}

	for _, e := range arch.entries {
		if e.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    e.name,
				IsDir:   true,
				ModTime: e.modTime,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		payload := solid[e.solidOffset : e.solidOffset+e.size]
		if err := sink.WriteEntry(format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         "Now Compress",
		}, bytes.NewReader(payload)); err != nil {
			return err
		}
	}
	return nil
}

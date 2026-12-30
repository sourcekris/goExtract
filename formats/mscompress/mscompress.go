// Package mscompress implements extraction for Microsoft compress.exe/expand.exe
// archives in SZDD, SZ, and KWAJ variants (including LZSS, XOR, Store, LZ+Huffman,
// and MSZIP methods).
package mscompress

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzss1"
	"github.com/sourcekris/goExtract/pkg/format"
)

var (
	magicSZDD = []byte{0x53, 0x5a, 0x44, 0x44, 0x88, 0xf0, 0x27, 0x33}
	magicKWAJ = []byte{0x4b, 0x57, 0x41, 0x4a, 0x88, 0xf0, 0x27, 0xd1}
	magicSZ   = []byte{0x53, 0x5a, 0x20, 0x88, 0xf0, 0x27, 0x33}
	magicMRNZ = []byte{0x4d, 0x52, 0x4e, 0x5a, 0x88, 0xf0, 0x27, 0x33}
)

const (
	variantSZDD = 1
	variantKWAJ = 2
	variantSZ   = 3
	variantMRNZ = 4

	cmprNone   = 0
	cmprXOR    = 1
	cmprLZSS18 = 2
	cmprLZHuff = 3
	cmprMSZIP  = 4
	cmprLZSS16 = 65536
	cmprMRNZ   = 65537
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for MS Installation Compression files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string   { return "mscompress" }
func (f *Format) Name() string { return "Microsoft Compress (SZDD/SZ/KWAJ)" }
func (f *Format) Extensions() []string {
	return []string{"ex_", "dl_", "tx_", "hl_", "in_", "sy_", "kwj", "szdd"}
}
func (f *Format) Headerless() bool { return false }

type header struct {
	variant      int
	method       int
	missingChar  byte
	origLen      int64
	origLenKnown bool
	dataOff      int64
	dataLen      int64
	embeddedName string
	mrnzObfCount int64
}

func variantName(v int) string {
	switch v {
	case variantSZDD:
		return "SZDD"
	case variantSZ:
		return "SZ"
	case variantKWAJ:
		return "KWAJ"
	case variantMRNZ:
		return "MRNZ"
	default:
		return ""
	}
}

func methodName(m int) string {
	switch m {
	case cmprNone:
		return "Store"
	case cmprXOR:
		return "XOR"
	case cmprLZSS16:
		return "SZDD-LZSS16"
	case cmprLZSS18:
		return "LZSS18"
	case cmprLZHuff:
		return "KWAJ-LZHuff"
	case cmprMSZIP:
		return "KWAJ-MSZIP"
	case cmprMRNZ:
		return "MRNZ-XOR"
	default:
		return fmt.Sprintf("Unknown(%d)", m)
	}
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < 12 {
		return nil, fmt.Errorf("mscompress: file too short")
	}
	var head [14]byte
	n := int64(len(head))
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(head[:n], 0); err != nil {
		return nil, err
	}

	if bytes.Equal(head[:8], magicSZDD) {
		if size < 14 {
			return nil, fmt.Errorf("mscompress: truncated SZDD header")
		}
		var method int
		switch head[8] {
		case 'A':
			method = cmprLZSS16
		case 'B':
			method = cmprLZSS18
		default:
			return nil, fmt.Errorf("mscompress: unsupported SZDD mode 0x%02x", head[8])
		}
		origLen := int64(binary.LittleEndian.Uint32(head[10:14]))
		return &header{
			variant:      variantSZDD,
			method:       method,
			missingChar:  head[9],
			origLen:      origLen,
			origLenKnown: true,
			dataOff:      14,
			dataLen:      size - 14,
		}, nil
	}

	if bytes.Equal(head[:7], magicSZ) {
		if head[7] != 0xd1 {
			return nil, fmt.Errorf("mscompress: unsupported SZ volume fragment 0x%02x", head[7])
		}
		origLen := int64(binary.LittleEndian.Uint32(head[8:12]))
		return &header{
			variant:      variantSZ,
			method:       cmprLZSS18,
			origLen:      origLen,
			origLenKnown: true,
			dataOff:      12,
			dataLen:      size - 12,
		}, nil
	}

	if bytes.Equal(head[:8], magicMRNZ) {
		ocount := int64(binary.LittleEndian.Uint32(head[8:12]))
		if ocount > 0xff {
			return nil, fmt.Errorf("mscompress: invalid MRNZ obfuscation count %d", ocount)
		}
		return &header{
			variant:      variantMRNZ,
			method:       cmprMRNZ,
			origLen:      size - 12,
			origLenKnown: true,
			dataOff:      12,
			dataLen:      size - 12,
			mrnzObfCount: ocount,
		}, nil
	}

	if bytes.Equal(head[:8], magicKWAJ) {
		if size < 14 {
			return nil, fmt.Errorf("mscompress: truncated KWAJ header")
		}
		method := int(binary.LittleEndian.Uint16(head[8:10]))
		dataOff := int64(binary.LittleEndian.Uint16(head[10:12]))
		flags := binary.LittleEndian.Uint16(head[12:14])
		if dataOff < 14 || dataOff > size {
			return nil, fmt.Errorf("mscompress: invalid KWAJ data offset %d", dataOff)
		}
		hdr := &header{
			variant: variantKWAJ,
			method:  method,
			dataOff: dataOff,
			dataLen: size - dataOff,
		}
		extLen := dataOff - 14
		if extLen > 0 {
			extBuf, err := archiveutil.ReadSlice(r, size, 14, extLen)
			if err != nil {
				return nil, err
			}
			pos := 0
			if flags&0x0001 != 0 && pos+4 <= len(extBuf) {
				hdr.origLen = int64(binary.LittleEndian.Uint32(extBuf[pos : pos+4]))
				hdr.origLenKnown = true
				pos += 4
			}
			if flags&0x0002 != 0 && pos+2 <= len(extBuf) {
				pos += 2
			}
			if flags&0x0004 != 0 && pos+2 <= len(extBuf) {
				n := int(binary.LittleEndian.Uint16(extBuf[pos : pos+2]))
				pos += 2 + n
			}
			var baseName string
			if flags&0x0008 != 0 && pos < len(extBuf) {
				maxEnd := pos + 9
				if maxEnd > len(extBuf) {
					maxEnd = len(extBuf)
				}
				if idx := bytes.IndexByte(extBuf[pos:maxEnd], 0); idx >= 0 {
					baseName = string(extBuf[pos : pos+idx])
					pos += idx + 1
				}
			}
			if flags&0x0010 != 0 && pos < len(extBuf) {
				maxEnd := pos + 4
				if maxEnd > len(extBuf) {
					maxEnd = len(extBuf)
				}
				if idx := bytes.IndexByte(extBuf[pos:maxEnd], 0); idx >= 0 {
					ext := string(extBuf[pos : pos+idx])
					if baseName != "" && ext != "" {
						baseName += "." + ext
					}
				}
			}
			hdr.embeddedName = baseName
		}
		if hdr.origLenKnown && (hdr.method == cmprNone || hdr.method == cmprXOR) && hdr.origLen < hdr.dataLen {
			hdr.dataLen = hdr.origLen
		}
		return hdr, nil
	}

	return nil, fmt.Errorf("mscompress: unrecognized signature")
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variantName(hdr.variant)}
}

func resolveName(hdr *header, sourceName string) string {
	if hdr.embeddedName != "" {
		return hdr.embeddedName
	}
	base := filepath.Base(sourceName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "expanded.bin"
	}
	if hdr.variant == variantSZDD && hdr.missingChar >= 32 && hdr.missingChar <= 126 {
		if strings.HasSuffix(base, "_") {
			return base[:len(base)-1] + string(hdr.missingChar)
		}
	}
	if strings.HasSuffix(base, "_") && len(base) > 1 {
		return base[:len(base)-1]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	sz := hdr.origLen
	if !hdr.origLenKnown {
		sz = -1
	}
	return []format.Entry{{
		Name:           resolveName(hdr, opts.OriginalName),
		Size:           sz,
		CompressedSize: hdr.dataLen,
		Method:         methodName(hdr.method),
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if hdr.origLenKnown {
		if _, err := archiveutil.CheckOutputSize(hdr.origLen, 0); err != nil {
			return fmt.Errorf("mscompress: %w", err)
		}
	}
	comp, err := archiveutil.ReadSlice(r, size, hdr.dataOff, hdr.dataLen)
	if err != nil {
		return fmt.Errorf("mscompress: read payload: %w", err)
	}

	var out []byte
	switch hdr.method {
	case cmprNone:
		out = comp
	case cmprXOR:
		out = make([]byte, len(comp))
		for i, b := range comp {
			out[i] = b ^ 0xff
		}
	case cmprLZSS16:
		out, err = lzss1.Decompress(comp, 16, ' ', hdr.origLen, hdr.origLenKnown)
	case cmprLZSS18:
		out, err = lzss1.Decompress(comp, 18, ' ', hdr.origLen, hdr.origLenKnown)
	case cmprLZHuff:
		out, err = decodeKWAJLZHuff(comp, hdr.origLen, hdr.origLenKnown)
	case cmprMSZIP:
		out, err = decodeMSZIP(comp, hdr.origLen, hdr.origLenKnown)
	case cmprMRNZ:
		out = make([]byte, len(comp))
		copy(out, comp)
		limit := int(hdr.mrnzObfCount)
		if limit > len(out) {
			limit = len(out)
		}
		for i := 0; i < limit; i++ {
			out[i] ^= 0xae
		}
	default:
		return fmt.Errorf("mscompress: unsupported compression method %d", hdr.method)
	}
	if err != nil {
		return err
	}

	return sink.WriteEntry(format.Entry{
		Name:           resolveName(hdr, opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: hdr.dataLen,
		Method:         methodName(hdr.method),
	}, bytes.NewReader(out))
}

// KWAJ method 3: 5-tree canonical Huffman + 4 KiB LZSS (MSB-first bitstream).
type msbBitReader struct {
	data    []byte
	bytePos int
	bitPos  int
	eof     bool
}

func (b *msbBitReader) readBits(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		if b.bytePos >= len(b.data) {
			b.eof = true
			return v << uint(n-i)
		}
		bit := (b.data[b.bytePos] >> uint(7-b.bitPos)) & 1
		v = (v << 1) | uint32(bit)
		b.bitPos++
		if b.bitPos == 8 {
			b.bitPos = 0
			b.bytePos++
		}
	}
	return v
}

type kwajNode struct {
	left, right int
	sym         int // -1 internal, >= 0 symbol
}

type kwajTree struct {
	nodes []kwajNode
}

func buildCanonicalTree(lengths []uint8) (*kwajTree, error) {
	maxLen := 0
	for _, l := range lengths {
		if int(l) > maxLen {
			maxLen = int(l)
		}
	}
	nodes := []kwajNode{{left: -1, right: -1, sym: -1}}
	if maxLen == 0 {
		return &kwajTree{nodes: nodes}, nil
	}
	if maxLen > 16 {
		return nil, fmt.Errorf("mscompress: KWAJ Huffman code length %d > 16", maxLen)
	}

	var code uint32
	prevLen := 0
	count := 0
	for l := 1; l <= maxLen; l++ {
		for sym, sl := range lengths {
			if int(sl) != l {
				continue
			}
			if count == 0 {
				code = 0
			} else {
				code = (code + 1) << uint(l-prevLen)
			}
			prevLen = l
			count++
			if code >= (uint32(1) << uint(l)) {
				return nil, fmt.Errorf("mscompress: oversubscribed KWAJ Huffman tree")
			}
			cur := 0
			for bitIdx := l - 1; bitIdx >= 0; bitIdx-- {
				bit := (code >> uint(bitIdx)) & 1
				var next int
				if bit == 0 {
					next = nodes[cur].left
					if next == -1 {
						next = len(nodes)
						nodes = append(nodes, kwajNode{left: -1, right: -1, sym: -1})
						nodes[cur].left = next
					}
				} else {
					next = nodes[cur].right
					if next == -1 {
						next = len(nodes)
						nodes = append(nodes, kwajNode{left: -1, right: -1, sym: -1})
						nodes[cur].right = next
					}
				}
				cur = next
			}
			nodes[cur].sym = sym
		}
	}
	return &kwajTree{nodes: nodes}, nil
}

func (t *kwajTree) decode(br *msbBitReader) (int, bool) {
	cur := 0
	for {
		if len(t.nodes) == 0 {
			br.eof = true
			return 0, false
		}
		if t.nodes[cur].sym >= 0 {
			return t.nodes[cur].sym, true
		}
		bit := br.readBits(1)
		if br.eof {
			return 0, false
		}
		if bit == 0 {
			cur = t.nodes[cur].left
		} else {
			cur = t.nodes[cur].right
		}
		if cur < 0 || cur >= len(t.nodes) {
			br.eof = true
			return 0, false
		}
	}
}

func readKWAJTree(br *msbBitReader, numSyms int, encType uint32) (*kwajTree, error) {
	lengths := make([]uint8, numSyms)
	switch encType {
	case 0:
		n := uint8(bits.Len(uint(numSyms - 1)))
		for i := range lengths {
			lengths[i] = n
		}
	case 1:
		lengths[0] = uint8(br.readBits(4))
		prev := lengths[0]
		for i := 1; i < numSyms && !br.eof; i++ {
			if br.readBits(1) == 0 {
				lengths[i] = prev
			} else if br.readBits(1) == 0 {
				lengths[i] = prev + 1
			} else {
				lengths[i] = uint8(br.readBits(4))
			}
			prev = lengths[i]
		}
	case 2:
		lengths[0] = uint8(br.readBits(4))
		prev := lengths[0]
		for i := 1; i < numSyms && !br.eof; i++ {
			n := br.readBits(2)
			if n == 3 {
				lengths[i] = uint8(br.readBits(4))
			} else {
				lengths[i] = uint8(int(prev) + int(n) - 1)
			}
			prev = lengths[i]
		}
	case 3:
		for i := 0; i < numSyms && !br.eof; i++ {
			lengths[i] = uint8(br.readBits(4))
		}
	default:
		return nil, fmt.Errorf("mscompress: invalid KWAJ tree encoding %d", encType)
	}
	if br.eof {
		return nil, fmt.Errorf("mscompress: truncated KWAJ Huffman tree")
	}
	return buildCanonicalTree(lengths)
}

func decodeKWAJLZHuff(src []byte, expectedLen int64, lenKnown bool) ([]byte, error) {
	if len(src) < 3 {
		return nil, fmt.Errorf("mscompress: truncated KWAJ LZHuff header")
	}
	br := &msbBitReader{data: src}
	symCounts := [5]int{16, 16, 32, 64, 256}
	var encTypes [5]uint32
	for i := 0; i < 5; i++ {
		encTypes[i] = br.readBits(4)
	}
	_ = br.readBits(4)
	if br.eof {
		return nil, fmt.Errorf("mscompress: truncated KWAJ LZHuff header")
	}

	var trees [5]*kwajTree
	for i := 0; i < 5; i++ {
		tr, err := readKWAJTree(br, symCounts[i], encTypes[i])
		if err != nil {
			return nil, err
		}
		trees[i] = tr
	}

	const winSize = 4096
	const winMask = winSize - 1
	var win [winSize]byte
	for i := range win {
		win[i] = ' '
	}
	curPos := 0

	var out []byte
	if lenKnown && expectedLen > 0 {
		capHint, err := archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, fmt.Errorf("mscompress: %w", err)
		}
		out = make([]byte, 0, capHint)
	}

	currMatchTree := trees[0]
	for {
		if lenKnown && int64(len(out)) >= expectedLen {
			break
		}
		v, ok := currMatchTree.decode(br)
		if !ok {
			break
		}
		if v != 0 {
			matchLen := v + 2
			x, ok := trees[3].decode(br)
			if !ok {
				break
			}
			y := int(br.readBits(6))
			if br.eof {
				break
			}
			matchPos := (curPos - ((x << 6) | y)) & winMask
			currMatchTree = trees[0]
			for k := 0; k < matchLen; k++ {
				if lenKnown && int64(len(out)) >= expectedLen {
					break
				}
				b := win[(matchPos+k)&winMask]
				win[curPos] = b
				curPos = (curPos + 1) & winMask
				out = append(out, b)
			}
			if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
				return nil, fmt.Errorf("mscompress: %w", err)
			}
		} else {
			x, ok := trees[2].decode(br)
			if !ok {
				break
			}
			if x != 31 {
				currMatchTree = trees[1]
			}
			for i := 0; i < x+1; i++ {
				if lenKnown && int64(len(out)) >= expectedLen {
					break
				}
				lit, ok := trees[4].decode(br)
				if !ok {
					return out, nil
				}
				b := byte(lit)
				win[curPos] = b
				curPos = (curPos + 1) & winMask
				out = append(out, b)
			}
			if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
				return nil, fmt.Errorf("mscompress: %w", err)
			}
		}
	}
	return out, nil
}

func decodeMSZIP(src []byte, expectedLen int64, lenKnown bool) ([]byte, error) {
	var out []byte
	pos := 0
	for pos+4 <= len(src) {
		blkLenRaw := int(binary.LittleEndian.Uint16(src[pos : pos+2]))
		if blkLenRaw < 2 {
			return nil, fmt.Errorf("mscompress: invalid MSZIP block length %d", blkLenRaw)
		}
		if src[pos+2] != 'C' || src[pos+3] != 'K' {
			return nil, fmt.Errorf("mscompress: missing MSZIP 'CK' signature at offset %d", pos)
		}
		blkDataLen := blkLenRaw - 2
		pos += 4
		if pos+blkDataLen > len(src) {
			return nil, fmt.Errorf("mscompress: truncated MSZIP block")
		}
		blkData := src[pos : pos+blkDataLen]
		pos += blkDataLen

		var dict []byte
		if len(out) > 32768 {
			dict = out[len(out)-32768:]
		} else {
			dict = out
		}
		fr := flate.NewReaderDict(bytes.NewReader(blkData), dict)
		chunk, err := io.ReadAll(io.LimitReader(fr, 65536))
		_ = fr.Close()
		if err != nil {
			return nil, fmt.Errorf("mscompress: MSZIP deflate error: %w", err)
		}
		out = append(out, chunk...)
		if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
			return nil, fmt.Errorf("mscompress: %w", err)
		}
		if len(chunk) < 32768 {
			break
		}
	}
	if lenKnown && int64(len(out)) > expectedLen {
		out = out[:expectedLen]
	}
	return out, nil
}

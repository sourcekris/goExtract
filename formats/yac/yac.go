package yac

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	yacMinHdrSize   = 0x36
	yacMaxHdrSize   = 0x0FFF
	yacEntryFixedSz = 19
	yacNumSyms      = 0x300 // 768 Huffman symbols
	yacMaxNodes     = 0x600 // 1536 nodes (768 leaves + up to 767 internal)
)

var (
	yacMagic     = [2]byte{'Y', 'C'}
	yacWatermark = []byte("A.Shurna")
	yacCRC16Tab  = buildYACCRC16Table()
)

func buildYACCRC16Table() [256]uint16 {
	var tab [256]uint16
	for i := 0; i < 256; i++ {
		c := uint16(i) << 8
		for b := 0; b < 8; b++ {
			if (c & 0x8000) != 0 {
				c = (c << 1) ^ 0x1021
			} else {
				c <<= 1
			}
		}
		tab[i] = c
	}
	return tab
}

// yacCRC16 computes YAC's non-standard MSB-first CCITT-16 checksum (YAC.EXE @ 0x1DEA):
// crc = ((crc << 8) | b) ^ tab[crc >> 8].
func yacCRC16(crc uint16, data []byte) uint16 {
	for _, b := range data {
		crc = ((crc << 8) | uint16(b)) ^ yacCRC16Tab[crc>>8]
	}
	return crc
}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Aleksandras Surna's YAC v1.02 (.yac/.yc)
// archives, supporting multi-block auto-solid archives, YAC's custom CCITT-16 CRC
// verification, and its 768-symbol BST-Huffman + LZ77 + match-history ring codec.
type Format struct{}

func (*Format) ID() string           { return "yac" }
func (*Format) Name() string         { return "YAC Archive" }
func (*Format) Extensions() []string { return []string{"yac", "yc"} }
func (*Format) Headerless() bool     { return false }

type yacFileEntry struct {
	name     string
	origSize uint32
	crc16    uint16
	modTime  time.Time
	attr     uint16
	deleted  bool
	streamOff int64
}

type yacBlock struct {
	verMade     uint16
	histSize    uint16
	streamTotal int64
	payloadOff  int64
	payloadLen  int64
	totalOrig   int64
	files       []yacFileEntry
}

type parsedYAC struct {
	verMade uint16
	blocks  []yacBlock
}

func parseArchive(r io.ReaderAt, size int64) (*parsedYAC, error) {
	if size < yacMinHdrSize {
		return nil, errors.New("yac: archive too small")
	}
	arc := &parsedYAC{}
	var off int64
	for off < size {
		if off+20 > size {
			if len(arc.blocks) > 0 {
				break
			}
			return nil, errors.New("yac: truncated block header")
		}
		var lead [20]byte
		if _, err := r.ReadAt(lead[:], off); err != nil {
			return nil, err
		}
		if lead[14] != yacMagic[0] || lead[15] != yacMagic[1] {
			if len(arc.blocks) > 0 {
				break
			}
			return nil, errors.New("yac: invalid YC signature")
		}
		wantCRC := binary.LittleEndian.Uint16(lead[0:2])
		hdrSize := int(binary.LittleEndian.Uint16(lead[2:4]))
		blockSize := int64(binary.LittleEndian.Uint32(lead[4:8]))
		blockType := binary.LittleEndian.Uint16(lead[8:10])
		verNeeded := binary.LittleEndian.Uint16(lead[10:12])
		verMade := binary.LittleEndian.Uint16(lead[12:14])

		if hdrSize < yacMinHdrSize || hdrSize > yacMaxHdrSize || int64(hdrSize) > blockSize || off+blockSize > size {
			return nil, fmt.Errorf("yac: invalid block header/size at offset %d", off)
		}
		if blockType != 1 {
			return nil, fmt.Errorf("yac: unsupported block type %d", blockType)
		}
		if verNeeded > 0x0100 {
			return nil, fmt.Errorf("yac: unsupported version 0x%04x", verNeeded)
		}

		hdr := make([]byte, hdrSize)
		if _, err := r.ReadAt(hdr, off); err != nil {
			return nil, err
		}
		if gotCRC := yacCRC16(0, hdr[2:]); gotCRC != wantCRC {
			return nil, fmt.Errorf("yac: header CRC-16 mismatch at offset %d: got 0x%04x, want 0x%04x", off, gotCRC, wantCRC)
		}

		fileCount := int(binary.LittleEndian.Uint16(hdr[0x14:0x16]))
		streamTotal := int64(binary.LittleEndian.Uint32(hdr[0x16:0x1A]))
		histSize := binary.LittleEndian.Uint16(hdr[0x1A:0x1C])
		if histSize == 0 || (histSize&(histSize-1)) != 0 {
			return nil, fmt.Errorf("yac: invalid match history size %d", histSize)
		}

		blk := yacBlock{
			verMade:     verMade,
			histSize:    histSize,
			streamTotal: streamTotal,
			payloadOff:  off + int64(hdrSize),
			payloadLen:  blockSize - int64(hdrSize),
		}

		pos := yacMinHdrSize
		var streamOff int64
		for i := 0; i < fileCount; i++ {
			if pos+yacEntryFixedSz > hdrSize {
				return nil, fmt.Errorf("yac: truncated file entry %d in block at %d", i, off)
			}
			entFlags := hdr[pos]
			nameLen := int(binary.LittleEndian.Uint16(hdr[pos+1 : pos+3]))
			dosTime := binary.LittleEndian.Uint16(hdr[pos+3 : pos+5])
			dosDate := binary.LittleEndian.Uint16(hdr[pos+5 : pos+7])
			attr := binary.LittleEndian.Uint16(hdr[pos+7 : pos+9])
			origSize := binary.LittleEndian.Uint32(hdr[pos+9 : pos+13])
			fileCRC := binary.LittleEndian.Uint16(hdr[pos+13 : pos+15])
			pos += yacEntryFixedSz

			if pos+nameLen > hdrSize {
				return nil, fmt.Errorf("yac: truncated filename in entry %d", i)
			}
			rawName := string(bytes.TrimRight(hdr[pos:pos+nameLen], "\x00"))
			pos += nameLen
			cleanName := strings.TrimLeft(strings.ReplaceAll(rawName, "\\", "/"), "/")

			blk.files = append(blk.files, yacFileEntry{
				name:      cleanName,
				origSize:  origSize,
				crc16:     fileCRC,
				modTime:   archtime.FromDOSParts(dosDate, dosTime),
				attr:      attr,
				deleted:   entFlags != 0,
				streamOff: streamOff,
			})
			if (attr & 0x10) == 0 {
				streamOff += int64(origSize)
			}
		}
		blk.totalOrig = streamOff
		if len(arc.blocks) == 0 {
			arc.verMade = verMade
		}
		arc.blocks = append(arc.blocks, blk)
		off += blockSize
	}

	if len(arc.blocks) == 0 {
		return nil, errors.New("yac: no archive blocks found")
	}
	return arc, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < yacMinHdrSize {
		return format.ProbeResult{}
	}
	var lead [16]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if lead[14] != yacMagic[0] || lead[15] != yacMagic[1] {
		return format.ProbeResult{}
	}
	arc, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("YAC v%d.%02d", arc.verMade>>8, arc.verMade&0xFF),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	var out []format.Entry
	for _, blk := range arc.blocks {
		for _, fe := range blk.files {
			if fe.deleted || fe.name == "" {
				continue
			}
			out = append(out, format.Entry{
				Name:    fe.name,
				Size:    int64(fe.origSize),
				ModTime: fe.modTime,
				Method:  "YAC",
				CRC:     uint32(fe.crc16),
				HasCRC:  true,
				IsDir:   (fe.attr&0x10) != 0 && fe.origSize == 0,
			})
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, blk := range arc.blocks {
		payload := make([]byte, blk.payloadLen)
		if blk.payloadLen > 0 {
			if _, err := r.ReadAt(payload, blk.payloadOff); err != nil {
				return err
			}
		}
		streamCap := blk.streamTotal
		if streamCap < blk.totalOrig {
			streamCap = blk.totalOrig
		}
		plain, err := decompressYAC(payload, streamCap, int(blk.histSize))
		if err != nil {
			return fmt.Errorf("yac: decompression failed: %w", err)
		}
		for _, fe := range blk.files {
			if fe.deleted || fe.name == "" {
				continue
			}
			isDir := (fe.attr&0x10) != 0 && fe.origSize == 0
			entry := format.Entry{
				Name:    fe.name,
				Size:    int64(fe.origSize),
				ModTime: fe.modTime,
				Method:  "YAC",
				CRC:     uint32(fe.crc16),
				HasCRC:  true,
				IsDir:   isDir,
			}
			if isDir {
				if err := sink.WriteEntry(entry, nil); err != nil {
					return err
				}
				continue
			}
			end := fe.streamOff + int64(fe.origSize)
			if end > int64(len(plain)) {
				return fmt.Errorf("yac: file %q exceeds decoded solid stream (%d > %d)", fe.name, end, len(plain))
			}
			fileData := plain[fe.streamOff:end]
			if gotCRC := yacCRC16(0, fileData); gotCRC != fe.crc16 {
				return fmt.Errorf("yac: %s CRC-16 mismatch: got 0x%04x, want 0x%04x", fe.name, gotCRC, fe.crc16)
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(fileData)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------- YAC Decompressor (YAC.EXE @ 0xBDC0..0xD65B & 0x9B3C) ----------

type yacBitReader struct {
	data    []byte
	bytePos int
	bitPos  uint
}

func (b *yacBitReader) peek32() uint32 {
	var v uint32
	for i := 0; i < 4; i++ {
		if b.bytePos+i < len(b.data) {
			v |= uint32(b.data[b.bytePos+i]) << uint(i*8)
		}
	}
	return v >> b.bitPos
}

func (b *yacBitReader) advance(n uint) {
	tot := uint(b.bytePos)*8 + b.bitPos + n
	b.bytePos = int(tot >> 3)
	b.bitPos = tot & 7
}

func (b *yacBitReader) readBits(n uint) uint32 {
	if n == 0 {
		return 0
	}
	v := b.peek32() & ((uint32(1) << n) - 1)
	b.advance(n)
	return v
}

type yacHuffTree struct {
	child0 [yacMaxNodes]int16 // 0-bit branch (YAC.EXE @ [0x4200])
	child1 [yacMaxNodes]int16 // 1-bit branch (YAC.EXE @ [0x1E00])
	root   int16
}

// buildYACHuffTree replicates YAC.EXE @ 0x9B3C..0x9F4F verbatim (BST priority queue
// + ascending-symbol child assignment where first visited child gets bit 1).
func buildYACHuffTree(weights *[yacNumSyms]uint32) (*yacHuffTree, error) {
	var w [yacMaxNodes]uint32
	copy(w[:yacNumSyms], weights[:])

	var parent [yacMaxNodes]int16
	var bstLeft [yacMaxNodes]int16  // [0x1E00] during BST phase
	var bstRight [yacMaxNodes]int16 // [0x4200] during BST phase
	for i := range parent {
		parent[i] = -1
		bstLeft[i] = -1
		bstRight[i] = -1
	}

	// Find first non-zero symbol to seed BST root.
	bstRoot := int16(-1)
	for i := 0; i < yacNumSyms; i++ {
		if w[i] != 0 {
			bstRoot = int16(i)
			break
		}
	}
	if bstRoot < 0 {
		return nil, errors.New("empty huffman tree")
	}

	bstInsert := func(node int16) {
		bstLeft[node] = -1
		bstRight[node] = -1
		cur := bstRoot
		nw := w[node]
		for {
			if w[cur] >= nw {
				if bstLeft[cur] == -1 {
					bstLeft[cur] = node
					return
				}
				cur = bstLeft[cur]
			} else {
				if bstRight[cur] == -1 {
					bstRight[cur] = node
					return
				}
				cur = bstRight[cur]
			}
		}
	}

	bstPopMin := func() int16 {
		prev := int16(-1)
		cur := bstRoot
		for bstLeft[cur] != -1 {
			prev = cur
			cur = bstLeft[cur]
		}
		if prev == -1 {
			bstRoot = bstRight[cur]
		} else {
			bstLeft[prev] = bstRight[cur]
		}
		return cur
	}

	// Phase 1: insert remaining non-zero leaves (0x9B8C..0x9C60).
	for i := int(bstRoot) + 1; i < yacNumSyms; i++ {
		if w[i] != 0 {
			bstInsert(int16(i))
		}
	}

	// Phase 2: repeatedly combine two minimum-weight nodes (0x9C61..0x9EF2).
	nextNode := int16(yacNumSyms)
	for bstRoot != -1 {
		min1 := bstPopMin()
		if bstRoot == -1 {
			break
		}
		min2 := bstPopMin()
		if int(nextNode) >= yacMaxNodes {
			return nil, errors.New("huffman tree overflow")
		}
		w[nextNode] = w[min1] + w[min2]
		parent[min1] = nextNode
		parent[min2] = nextNode
		parent[nextNode] = -1
		if bstRoot == -1 {
			break
		}
		bstInsert(nextNode)
		nextNode++
	}

	// Phase 3: build final decoding tree from parent pointers in ascending symbol order (0x9CCF..0x9F48).
	t := &yacHuffTree{}
	for i := range t.child0 {
		t.child0[i] = -1
		t.child1[i] = -1
	}
	for sym := 0; sym < yacNumSyms; sym++ {
		if w[sym] == 0 {
			continue
		}
		cur := int16(sym)
		p := parent[cur]
		for p != -1 {
			if t.child1[p] == -1 {
				t.child1[p] = cur
			}
			if t.child1[p] != cur && t.child0[p] == -1 {
				t.child0[p] = cur
			}
			cur = p
			p = parent[p]
		}
	}

	// Find root by walking up from first non-zero symbol (0xC245..0xC290).
	r := bstRoot
	if r < 0 {
		for i := 0; i < yacNumSyms; i++ {
			if w[i] != 0 {
				r = int16(i)
				break
			}
		}
	}
	for parent[r] != -1 {
		r = parent[r]
	}
	t.root = r
	return t, nil
}

func (b *yacBitReader) decodeSym(t *yacHuffTree) (int, error) {
	node := t.root
	bits := b.peek32()
	used := uint(0)
	for node >= yacNumSyms {
		if used == 24 {
			b.advance(used)
			bits = b.peek32()
			used = 0
		}
		if (bits & 1) != 0 {
			node = t.child1[node]
		} else {
			node = t.child0[node]
		}
		bits >>= 1
		used++
		if node < 0 {
			return 0, errors.New("invalid huffman path")
		}
	}
	b.advance(used)
	return int(node), nil
}

func (b *yacBitReader) decodeDist(sym int) uint32 {
	bits := (sym >> 4) - 16
	if bits <= 1 {
		return uint32(bits)
	}
	n := uint(bits - 1)
	return (uint32(1) << n) + b.readBits(n)
}

func (b *yacBitReader) decodeLen(sym int) int {
	k := sym & 0x0F
	if k < 5 {
		return k + 2
	}
	if k < 13 {
		bits := uint(k - 4)
		return (1 << bits) + int(b.readBits(bits)) + 5
	}
	return int(b.readBits(16))
}

type yacHistEntry struct {
	absPos int
	length int
}

func decompressYAC(payload []byte, totalOrig int64, histSize int) ([]byte, error) {
	if totalOrig == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(totalOrig, 0)
	if err != nil {
		return nil, err
	}
	br := &yacBitReader{data: payload}
	out := make([]byte, 0, initCap)
	hist := make([]yacHistEntry, histSize)
	histMask := histSize - 1
	histHead := 0
	lastDist := int64(-1)

	recordHist := func(pos, length int) {
		hist[histHead] = yacHistEntry{absPos: pos, length: length}
		histHead = (histHead + 1) & histMask
	}

	copyMatch := func(srcPos, length int) error {
		if srcPos < 0 || srcPos >= len(out) {
			return fmt.Errorf("invalid match source offset %d (out len %d)", srcPos, len(out))
		}
		if int64(len(out))+int64(length) > totalOrig {
			return errors.New("match exceeds total uncompressed size")
		}
		for i := 0; i < length; i++ {
			out = append(out, out[srcPos+i])
		}
		return nil
	}

	for {
		// State 0: block type (3 bits): 0 = EOF, 1 = Huffman block (0xBDCE..0xBE59).
		blkType := br.readBits(3)
		if blkType == 0 {
			break
		}
		if blkType != 1 {
			return nil, fmt.Errorf("invalid block type %d", blkType)
		}

		// Read 768 symbol weights (0xBE5A..0xC20C).
		var weights [yacNumSyms]uint32
		symIdx := 0
		lastLen := 0
		for symIdx < yacNumSyms {
			code := br.readBits(3)
			switch {
			case code == 0:
				weights[symIdx] = 0
				lastLen = 0
				symIdx++
			case code >= 1 && code <= 4:
				l := int(code) + 7
				weights[symIdx] = uint32(0x100000) >> uint(l)
				lastLen = l
				symIdx++
			case code == 7:
				e := int(br.readBits(4))
				if e == 0 {
					return nil, errors.New("invalid escape code length 0")
				}
				l := e
				if e >= 8 && e <= 11 {
					l = e + 8
				}
				weights[symIdx] = uint32(0x100000) >> uint(l)
				lastLen = l
				symIdx++
			case code == 5:
				if symIdx == 0 {
					return nil, errors.New("RLE repeat at symbol 0")
				}
				rep := int(br.readBits(2)) + 2
				var w uint32
				if lastLen != 0 {
					w = uint32(0x100000) >> uint(lastLen)
				}
				for k := 0; k < rep; k++ {
					if symIdx >= yacNumSyms {
						return nil, errors.New("tree weight RLE overflow")
					}
					weights[symIdx] = w
					symIdx++
				}
			case code == 6:
				if symIdx == 0 {
					return nil, errors.New("long RLE repeat at symbol 0")
				}
				rep := int(br.readBits(12))
				var w uint32
				if lastLen != 0 {
					w = uint32(0x100000) >> uint(lastLen)
				}
				for k := 0; k < rep; k++ {
					if symIdx >= yacNumSyms {
						return nil, errors.New("tree weight long RLE overflow")
					}
					weights[symIdx] = w
					symIdx++
				}
			}
		}

		// Author's watermark adjustment (0xC218..0xC23E): double weights of "A.Shurna".
		for _, ch := range yacWatermark {
			weights[ch] <<= 1
		}

		tree, err := buildYACHuffTree(&weights)
		if err != nil {
			return nil, err
		}

		// State 1: read 22-bit token count (low 16 bits used per 0xC87C..0xC8CE).
		tokCount := int(br.readBits(22) & 0xFFFF)

		// State 2: decode tokCount tokens (0xC4A0..0xC777 & 0xC422..0xC49F).
		for tok := 0; tok < tokCount; tok++ {
			sym, err := br.decodeSym(tree)
			if err != nil {
				return nil, err
			}
			if sym < 256 {
				if int64(len(out)) >= totalOrig {
					return nil, errors.New("literal exceeds total uncompressed size")
				}
				out = append(out, byte(sym))
			} else if (sym & 0x0F) == 0x0F {
				// Type 1: match-history reference (0xD59E..0xD64B).
				arg := int(br.decodeDist(sym))
				idx := (histHead - arg) & histMask
				h := hist[idx]
				curPos := len(out)
				if err := copyMatch(h.absPos, h.length); err != nil {
					return nil, err
				}
				recordHist(curPos, h.length)
			} else if (sym & 0x2F0) == 0x2F0 {
				// Type 2: repeat last distance with new length (0xD4F6..0xD589).
				if lastDist < 0 {
					return nil, errors.New("repeat-distance match with no previous distance")
				}
				length := br.decodeLen(sym)
				curPos := len(out)
				if length >= 4 {
					recordHist(curPos, length)
				}
				if err := copyMatch(curPos-int(lastDist)-1, length); err != nil {
					return nil, err
				}
			} else {
				// Type 3: normal LZ77 match (0xD45E..0xD4F3).
				length := br.decodeLen(sym)
				dist := int64(br.decodeDist(sym))
				curPos := len(out)
				if length >= 4 {
					recordHist(curPos, length)
				}
				if err := copyMatch(curPos-int(dist)-1, length); err != nil {
					return nil, err
				}
				lastDist = dist
			}
		}
	}

	return out, nil
}

package pma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements PMarc (.pma) archive extraction (-pm0-, -pm1-, -pm2-).
type Format struct{}

func (f *Format) ID() string           { return "pma" }
func (f *Format) Name() string         { return "PMarc (PMA)" }
func (f *Format) Extensions() []string { return []string{"pma"} }
func (f *Format) Headerless() bool     { return false }

func acceptMethod(m string) bool {
	return m == "-pm0-" || m == "-pm1-" || m == "-pm2-"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 22 {
		return format.ProbeResult{}
	}
	if _, err := lzhuf.ParseLHAMembers(r, size, acceptMethod); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := lzhuf.ParseLHAMembers(r, size, acceptMethod)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.Name,
			Size:           m.OrigSize,
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			Method:         strings.TrimSpace(m.Method),
			CRC:            uint32(m.CRC16),
			HasCRC:         m.HasCRC,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := lzhuf.ParseLHAMembers(r, size, acceptMethod)
	if err != nil {
		return err
	}
	for _, m := range members {
		sr := io.NewSectionReader(r, m.DataOffset, m.PackedSize)
		var out bytes.Buffer

		switch m.Method {
		case "-pm0-":
			if _, err := io.Copy(&out, sr); err != nil {
				return fmt.Errorf("pma: copy %q: %w", m.Name, err)
			}
		case "-pm1-":
			if err := decodePM1(sr, &out, m.OrigSize); err != nil {
				return fmt.Errorf("pma: pm1 decode %q: %w", m.Name, err)
			}
		case "-pm2-":
			if err := decodePM2(sr, &out, m.OrigSize); err != nil {
				return fmt.Errorf("pma: pm2 decode %q: %w", m.Name, err)
			}
		default:
			return fmt.Errorf("pma: unsupported method %q", m.Method)
		}

		raw := out.Bytes()
		if m.HasCRC {
			if got := crc16.ChecksumARC(raw); got != m.CRC16 {
				return fmt.Errorf("pma: CRC-16 mismatch for %q (expected %04X, got %04X)", m.Name, m.CRC16, got)
			}
		}

		entry := format.Entry{
			Name:           m.Name,
			Size:           int64(len(raw)),
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			Method:         m.Method,
			CRC:            uint32(m.CRC16),
			HasCRC:         m.HasCRC,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}

// --- Shared PMarc adaptive byte history list ---

type varLenEntry struct {
	offset int
	bits   int
}

type historyList struct {
	prev [256]byte
	next [256]byte
	head byte
}

func (h *historyList) init() {
	for i := 0; i < 256; i++ {
		h.prev[i] = byte(i + 1)
		h.next[i] = byte(i - 1)
	}
	h.head = 0x20
	h.prev[0x7f], h.next[0x00] = 0x00, 0x7f
	h.prev[0x1f], h.next[0xa0] = 0xa0, 0x1f
	h.prev[0xdf], h.next[0x80] = 0x80, 0xdf
	h.prev[0x9f], h.next[0xe0] = 0xe0, 0x9f
	h.prev[0xff], h.next[0x20] = 0x20, 0xff
}

func (h *historyList) find(count byte) byte {
	code := h.head
	if count < 128 {
		for i := byte(0); i < count; i++ {
			code = h.prev[code]
		}
	} else {
		for i := 0; i < 256-int(count); i++ {
			code = h.next[code]
		}
	}
	return code
}

func (h *historyList) update(b byte) {
	if h.head == b {
		return
	}
	p, n := h.prev[b], h.next[b]
	h.prev[n] = p
	h.next[p] = n

	oldNext := h.next[h.head]
	h.prev[b] = h.head
	h.next[b] = oldNext
	h.prev[oldNext] = b
	h.next[h.head] = b
	h.head = b
}

// --- PMarc -pm2- decoder (ported from fragglet/lhasa lib/pm2_decoder.c) ---

const (
	pm2RingSize   = 8192
	pm2TreeLeaf   = 0x80
	pm2CodeElems  = 65
	pm2OffElems   = 17
)

var pm2HistoryDecode = [8]varLenEntry{
	{0, 3}, {8, 3}, {16, 4}, {32, 5},
	{64, 5}, {96, 5}, {128, 6}, {192, 6},
}

var pm2CopyDecode = [6]varLenEntry{
	{17, 3}, {25, 3}, {33, 5}, {65, 6}, {129, 7}, {256, 0},
}

type pm2Decoder struct {
	br             *bitreader.MSBReader
	out            *bytes.Buffer
	origLen        int64
	written        int64
	treeState      int
	rebuildRem     int
	ring           [pm2RingSize]byte
	ringPos        int
	hist           historyList
	codeTree       [pm2CodeElems]byte
	offsetTree     [pm2OffElems]byte
	needOffsetTree bool
}

func initTree(t []byte) {
	for i := range t {
		t[i] = pm2TreeLeaf
	}
}

func buildTree(tree []byte, lengths []byte) {
	initTree(tree)
	nextEntry := 0
	allocated := 1
	codeLen := byte(0)

	for {
		newNodes := (allocated - nextEntry) * 2
		if allocated+newNodes <= len(tree) {
			endOff := allocated
			for nextEntry < endOff {
				tree[nextEntry] = byte(allocated)
				allocated += 2
				nextEntry++
			}
		}
		codeLen++

		remaining := false
		for i, l := range lengths {
			if l == codeLen {
				if nextEntry < allocated {
					tree[nextEntry] = byte(i) | pm2TreeLeaf
					nextEntry++
				}
			} else if l > codeLen {
				remaining = true
			}
		}
		if !remaining {
			break
		}
	}
}

func readFromTree(br *bitreader.MSBReader, tree []byte) (int, error) {
	code := tree[0]
	for (code & pm2TreeLeaf) == 0 {
		bit, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		idx := int(code) + int(bit)
		if idx >= len(tree) {
			return 0, errors.New("pma: tree index out of range")
		}
		code = tree[idx]
	}
	return int(code &^ pm2TreeLeaf), nil
}

func (d *pm2Decoder) readCodeTree() error {
	nc, err := d.br.ReadBits(5)
	if err != nil {
		return err
	}
	minLen, err := d.br.ReadBits(3)
	if err != nil {
		return err
	}
	numCodes := int(nc)
	if numCodes > 29 {
		return fmt.Errorf("pma: invalid pm2 code count %d", numCodes)
	}
	d.needOffsetTree = numCodes >= 10 && !(numCodes == 29 && minLen == 0)
	if minLen == 0 {
		if numCodes == 0 {
			return errors.New("pma: empty pm2 single-code tree")
		}
		d.codeTree[0] = byte(numCodes-1) | pm2TreeLeaf
		return nil
	}
	lenBits, err := d.br.ReadBits(3)
	if err != nil {
		return err
	}
	lengths := make([]byte, numCodes)
	for i := 0; i < numCodes; i++ {
		val, err := d.br.ReadBits(int(lenBits))
		if err != nil {
			return err
		}
		if val == 0 {
			lengths[i] = 0
		} else {
			lengths[i] = byte(minLen + val - 1)
		}
	}
	buildTree(d.codeTree[:], lengths)
	return nil
}

func (d *pm2Decoder) readOffsetTree(numOffsets int) error {
	if !d.needOffsetTree {
		return nil
	}
	lengths := make([]byte, numOffsets)
	numCodes := 0
	single := 0
	for off := 0; off < numOffsets; off++ {
		l, err := d.br.ReadBits(3)
		if err != nil {
			return err
		}
		lengths[off] = byte(l)
		if l != 0 {
			single = off
			numCodes++
		}
	}
	if numCodes == 1 {
		d.offsetTree[0] = byte(single) | pm2TreeLeaf
		return nil
	}
	buildTree(d.offsetTree[:], lengths)
	return nil
}

func (d *pm2Decoder) rebuildTree() error {
	switch d.treeState {
	case 0:
		if err := d.readCodeTree(); err != nil {
			return err
		}
		if err := d.readOffsetTree(5); err != nil {
			return err
		}
		d.treeState = 1
		d.rebuildRem = 1024
	case 1:
		if err := d.readOffsetTree(6); err != nil {
			return err
		}
		d.treeState = 2
		d.rebuildRem = 1024
	case 2:
		if err := d.readOffsetTree(7); err != nil {
			return err
		}
		d.treeState = 3
		d.rebuildRem = 2048
	case 3:
		b, err := d.br.ReadBit()
		if err != nil {
			return err
		}
		if b == 1 {
			if err := d.readCodeTree(); err != nil {
				return err
			}
		}
		if err := d.readOffsetTree(8); err != nil {
			return err
		}
		d.treeState = 4
		d.rebuildRem = 4096
	default:
		b, err := d.br.ReadBit()
		if err != nil {
			return err
		}
		if b == 1 {
			if err := d.readCodeTree(); err != nil {
				return err
			}
			if err := d.readOffsetTree(8); err != nil {
				return err
			}
		}
		d.rebuildRem = 4096
	}
	return nil
}

func (d *pm2Decoder) emitByte(b byte) error {
	d.ring[d.ringPos] = b
	d.ringPos = (d.ringPos + 1) & (pm2RingSize - 1)
	if d.written < d.origLen {
		d.out.WriteByte(b)
		d.written++
	}
	d.hist.update(b)
	d.rebuildRem--
	if d.rebuildRem == 0 && d.written < d.origLen {
		return d.rebuildTree()
	}
	return nil
}

func decodePM2(r io.Reader, out *bytes.Buffer, origLen int64) error {
	if origLen == 0 {
		return nil
	}
	d := &pm2Decoder{
		br:      bitreader.NewMSB(r),
		out:     out,
		origLen: origLen,
	}
	for i := range d.ring {
		d.ring[i] = ' '
	}
	d.hist.init()
	initTree(d.codeTree[:])
	initTree(d.offsetTree[:])

	// First bit in -pm2- stream is discarded.
	if _, err := d.br.ReadBit(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := d.rebuildTree(); err != nil {
		return err
	}

	for d.written < d.origLen {
		code, err := readFromTree(d.br, d.codeTree[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if code < 8 {
			entry := pm2HistoryDecode[code]
			extra, err := d.br.ReadBits(entry.bits)
			if err != nil {
				return err
			}
			b := d.hist.find(byte(entry.offset + int(extra)))
			if err := d.emitByte(b); err != nil {
				return err
			}
		} else {
			c := code - 8
			var toCopy int
			if c < 15 {
				toCopy = c + 2
			} else if c-15 < len(pm2CopyDecode) {
				entry := pm2CopyDecode[c-15]
				extra, err := d.br.ReadBits(entry.bits)
				if err != nil {
					return err
				}
				toCopy = entry.offset + int(extra)
			} else {
				return fmt.Errorf("pma: invalid pm2 copy code %d", c)
			}

			var offset int
			if c == 0 {
				v, err := d.br.ReadBits(6)
				if err != nil {
					return err
				}
				offset = int(v)
			} else if c < 20 {
				val, err := readFromTree(d.br, d.offsetTree[:])
				if err != nil {
					return err
				}
				bits := 6
				base := 0
				if val != 0 {
					bits = val + 5
					base = 1 << uint(bits)
				}
				v, err := d.br.ReadBits(bits)
				if err != nil {
					return err
				}
				offset = base + int(v)
			} else {
				offset = 0
			}

			start := (d.ringPos + pm2RingSize - 1 - offset) & (pm2RingSize - 1)
			for i := 0; i < toCopy; i++ {
				b := d.ring[(start+i)&(pm2RingSize-1)]
				if err := d.emitByte(b); err != nil {
					return err
				}
				if d.written >= d.origLen {
					break
				}
			}
		}
	}
	return nil
}

// --- PMarc -pm1- decoder (ported from XADPMArc1Handle.m / lhasa) ---

var pm1CopyRanges = [15]varLenEntry{
	{0, 6}, {64, 8}, {0, 6}, {64, 9}, {576, 11}, {2624, 13},
	{64, 8},
	{576, 8}, {576, 9}, {576, 10},
	{2624, 8}, {2624, 9}, {2624, 10}, {2624, 11}, {2624, 12},
}

var pm1ByteRanges = [6]varLenEntry{
	{0, 4}, {16, 4}, {32, 5}, {64, 6}, {128, 6}, {192, 6},
}

var pm1ByteTrees = [32][5]byte{
	{0x12, 0x2d, 0xef, 0x1c, 0xab}, {0x12, 0x23, 0xde, 0xab, 0xcf},
	{0x12, 0x2c, 0xd2, 0xab, 0xef}, {0x12, 0xa2, 0xd2, 0xbc, 0xef},
	{0x12, 0xa2, 0xc2, 0xbd, 0xef}, {0x12, 0xa2, 0xcd, 0xb1, 0xef},
	{0x12, 0xab, 0x12, 0xcd, 0xef}, {0x12, 0xab, 0x1d, 0xc1, 0xef},
	{0x12, 0xab, 0xc1, 0xd1, 0xef}, {0xa1, 0x12, 0x2c, 0xde, 0xbf},
	{0xa1, 0x1d, 0x1c, 0xb1, 0xef}, {0xa1, 0x12, 0x2d, 0xef, 0xbc},
	{0xa1, 0x12, 0xb2, 0xde, 0xcf}, {0xa1, 0x12, 0xbc, 0xd1, 0xef},
	{0xa1, 0x1c, 0xb1, 0xd1, 0xef}, {0xa1, 0xb1, 0x12, 0xcd, 0xef},
	{0xa1, 0xb1, 0xc1, 0xd1, 0xef}, {0x12, 0x1c, 0xde, 0xab, 0x00},
	{0x12, 0xa2, 0xcd, 0xbe, 0x00}, {0x12, 0xab, 0xc1, 0xde, 0x00},
	{0xa1, 0x1d, 0x1c, 0xbe, 0x00}, {0xa1, 0x12, 0xbc, 0xde, 0x00},
	{0xa1, 0x1c, 0xb1, 0xde, 0x00}, {0xa1, 0xb1, 0xc1, 0xde, 0x00},
	{0x1d, 0x1c, 0xab, 0x00, 0x00}, {0x1c, 0xa1, 0xbd, 0x00, 0x00},
	{0x12, 0xab, 0xcd, 0x00, 0x00}, {0xa1, 0x1c, 0xbd, 0x00, 0x00},
	{0xa1, 0xb1, 0xcd, 0x00, 0x00}, {0xa1, 0xbc, 0x00, 0x00, 0x00},
	{0xab, 0x00, 0x00, 0x00, 0x00}, {0x00, 0x00, 0x00, 0x00, 0x00},
}

func decodePM1(r io.Reader, out *bytes.Buffer, origLen int64) error {
	if origLen == 0 {
		return nil
	}
	br := bitreader.NewMSB(r)
	const winSize = 16384
	var win [winSize]byte
	for i := range win {
		win[i] = ' '
	}
	var hist historyList
	hist.init()

	treeIdx, err := br.ReadBits(5)
	if err != nil {
		return err
	}
	tree := pm1ByteTrees[treeIdx]

	var pos int64
	bytesLeft := 0
	nextIsMatch := false

	emit := func(b byte) {
		win[pos&(winSize-1)] = b
		out.WriteByte(b)
		hist.update(b)
		pos++
	}

	nextBitAfter := func(threshold int64, def uint32) (uint32, error) {
		if pos >= threshold {
			return br.ReadBit()
		}
		return def, nil
	}

	readCopyRange := func() (int, error) {
		x, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		if x == 0 {
			x, err = nextBitAfter(576, 0)
			if err != nil {
				return 0, err
			}
			if x != 0 {
				return 4, nil
			}
			b, err := nextBitAfter(64, 0)
			return int(b), err
		}
		x, err = nextBitAfter(64, 1)
		if err != nil {
			return 0, err
		}
		if x == 0 {
			return 3, nil
		}
		x, err = nextBitAfter(2624, 1)
		if err != nil {
			return 0, err
		}
		if x != 0 {
			return 2, nil
		}
		return 5, nil
	}

	readCopyCount := func() (int, error) {
		x, err := br.ReadBits(2)
		if err != nil {
			return 0, err
		}
		if x < 3 {
			return int(x) + 3, nil
		}
		x, err = br.ReadBits(3)
		if err != nil {
			return 0, err
		}
		if x < 5 {
			return int(x) + 6, nil
		}
		if x == 5 {
			v, err := br.ReadBits(2)
			return int(v) + 11, err
		}
		if x == 6 {
			v, err := br.ReadBits(3)
			return int(v) + 15, err
		}
		x, err = br.ReadBits(6)
		if err != nil {
			return 0, err
		}
		if x < 62 {
			return int(x) + 23, nil
		}
		if x == 62 {
			v, err := br.ReadBits(5)
			return int(v) + 85, err
		}
		v, err := br.ReadBits(7)
		return int(v) + 117, err
	}

	readByteBlockCount := func() (int, error) {
		x, err := br.ReadBits(2)
		if err != nil {
			return 0, err
		}
		if x < 3 {
			return int(x) + 1, nil
		}
		x, err = br.ReadBits(3)
		if err != nil {
			return 0, err
		}
		if x < 7 {
			return int(x) + 4, nil
		}
		x, err = br.ReadBits(4)
		if err != nil {
			return 0, err
		}
		if x < 14 {
			return int(x) + 11, nil
		}
		if x == 14 {
			v, err := br.ReadBits(6)
			return int(v) + 25, err
		}
		v, err := br.ReadBits(7)
		return int(v) + 89, err
	}

	readByteVal := func() (byte, error) {
		idx := 0
		if tree[0] != 0 {
			ptr := 0
			for {
				bit, err := br.ReadBit()
				if err != nil {
					return 0, err
				}
				var child byte
				if bit == 0 {
					child = (tree[ptr] >> 4) & 0x0f
				} else {
					child = tree[ptr] & 0x0f
				}
				if child >= 10 {
					idx = int(child - 10)
					break
				}
				ptr += int(child)
				if ptr >= len(tree) {
					return 0, errors.New("pma: invalid pm1 byte tree traversal")
				}
			}
		}
		entry := pm1ByteRanges[idx]
		v, err := br.ReadBits(entry.bits)
		if err != nil {
			return 0, err
		}
		return hist.find(byte(entry.offset + int(v))), nil
	}

	for pos < origLen {
		if bytesLeft > 0 {
			bytesLeft--
			b, err := readByteVal()
			if err != nil {
				return err
			}
			emit(b)
			continue
		}
		isMatch := nextIsMatch
		if !isMatch {
			bit, err := br.ReadBit()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			isMatch = bit == 0
		}
		if isMatch {
			nextIsMatch = false
			ri, err := readCopyRange()
			if err != nil {
				return err
			}
			count := 2
			if ri >= 2 {
				count, err = readCopyCount()
				if err != nil {
					return err
				}
			}
			switch ri {
			case 3:
				if pos < 320 {
					ri = 6
				}
			case 4:
				switch {
				case pos < 832:
					ri = 7
				case pos < 1088:
					ri = 8
				case pos < 1600:
					ri = 9
				}
			case 5:
				switch {
				case pos < 2880:
					ri = 10
				case pos < 3136:
					ri = 11
				case pos < 3648:
					ri = 12
				case pos < 4672:
					ri = 13
				case pos < 6720:
					ri = 14
				}
			}
			entry := pm1CopyRanges[ri]
			v, err := br.ReadBits(entry.bits)
			if err != nil {
				return err
			}
			dist := entry.offset + int(v) + 1
			for i := 0; i < count && pos < origLen; i++ {
				b := win[(pos-int64(dist))&(winSize-1)]
				emit(b)
			}
		} else {
			cnt, err := readByteBlockCount()
			if err != nil {
				return err
			}
			bytesLeft = cnt
			if bytesLeft < 216 {
				nextIsMatch = true
			}
		}
	}
	return nil
}

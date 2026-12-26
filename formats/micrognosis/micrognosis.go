package micrognosis

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	marMinHeaderSize = 24 // 22 fixed LHA-style bytes + min 1-byte name + 2-byte CRC minus 1
	marStratusBase   = 0xB1

	marEOF    = 256
	marEscape = 257
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for the Micrognosis Compression Archiver
// v1.0 (MAR, .mar), an LHA-derived Stratus/MS-DOS archive format using Mark
// Nelson's "The Data Compression Book" codecs (-ah0- Adaptive Huffman, -hf0-
// Static Huffman, -ari- Order-0 Arithmetic) plus -lh0- Store and -lh4-/-lh5-.
type Format struct{}

func (f *Format) ID() string           { return "micrognosis" }
func (f *Format) Name() string         { return "Micrognosis Compression Archiver (MAR)" }
func (f *Format) Extensions() []string { return []string{"mar"} }
func (f *Format) Headerless() bool     { return false }

type marMember struct {
	name     string
	method   string
	compSize uint32
	origSize uint32
	modTime  time.Time
	crc16    uint16
	dataOff  int64
}

func isMicrognosisUniqueMethod(m string) bool {
	return m == "-ah0-" || m == "-hf0-" || m == "-ari-"
}

func isMicrognosisMethod(m string) bool {
	switch m {
	case "-ah0-", "-hf0-", "-ari-", "-lh0-", "-lh4-", "-lh5-":
		return true
	default:
		return false
	}
}

func parseMAR(r io.ReaderAt, size int64) ([]marMember, bool, error) {
	if size < marMinHeaderSize+3 {
		return nil, false, fmt.Errorf("micrognosis: archive too small (%d bytes)", size)
	}

	var members []marMember
	hasUnique := false
	hasStratusHdr := false
	off := int64(0)

	for off < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:1], off); err != nil {
			return nil, false, err
		}
		hsz := int(lead[0])
		if hsz == 0 {
			off++
			break
		}
		if hsz < 24 || off+2+int64(hsz) > size {
			return nil, false, fmt.Errorf("micrognosis: invalid header size %d at offset %d", hsz, off)
		}
		raw := make([]byte, 2+hsz)
		if _, err := r.ReadAt(raw, off); err != nil {
			return nil, false, err
		}

		wantSum := raw[1]
		var gotSum byte
		for _, b := range raw[2:] {
			gotSum += b
		}
		if gotSum != wantSum {
			return nil, false, fmt.Errorf("micrognosis: header checksum mismatch at offset %d: got 0x%02X, want 0x%02X", off, gotSum, wantSum)
		}

		method := string(raw[2:7])
		if !isMicrognosisMethod(method) {
			return nil, false, fmt.Errorf("micrognosis: unsupported method %q", method)
		}
		if isMicrognosisUniqueMethod(method) {
			hasUnique = true
		}

		compSize := binary.LittleEndian.Uint32(raw[7:11])
		origSize := binary.LittleEndian.Uint32(raw[11:15])
		dosTime := binary.LittleEndian.Uint16(raw[15:17])
		dosDate := binary.LittleEndian.Uint16(raw[17:19])
		level := raw[20]
		nameLen := int(raw[21])
		if nameLen == 0 || 22+nameLen+2 > len(raw) {
			return nil, false, fmt.Errorf("micrognosis: invalid filename length %d", nameLen)
		}
		if level == 1 && hsz == marStratusBase+nameLen {
			hasStratusHdr = true
		}

		name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(raw[22:22+nameLen])), "\\", "/"), "/")
		if name == "" {
			return nil, false, fmt.Errorf("micrognosis: empty member filename")
		}
		wantCRC := binary.LittleEndian.Uint16(raw[22+nameLen : 24+nameLen])

		dataOff := off + int64(len(raw))
		nextOff := dataOff + int64(compSize)
		if nextOff > size {
			return nil, false, fmt.Errorf("micrognosis: member %q data exceeds archive bounds (%d > %d)", name, nextOff, size)
		}

		members = append(members, marMember{
			name:     name,
			method:   method,
			compSize: compSize,
			origSize: origSize,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			crc16:    wantCRC,
			dataOff:  dataOff,
		})
		off = nextOff
	}

	if len(members) == 0 {
		return nil, false, fmt.Errorf("micrognosis: archive contains no members")
	}
	return members, hasUnique || hasStratusHdr, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < marMinHeaderSize+3 {
		return format.ProbeResult{}
	}
	var head [7]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if head[0] < 24 || !isMicrognosisMethod(string(head[2:7])) {
		return format.ProbeResult{}
	}
	members, isMAR, err := parseMAR(r, size)
	if err != nil || !isMAR || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Micrognosis MAR " + members[0].method,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseMAR(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseMAR(r, size)
	if err != nil {
		return err
	}

	for _, m := range members {
		if _, err := archiveutil.CheckOutputSize(int64(m.origSize), 0); err != nil {
			return fmt.Errorf("micrognosis: %s: %w", m.name, err)
		}
		raw, err := archiveutil.ReadSlice(r, size, m.dataOff, int64(m.compSize))
		if err != nil {
			return fmt.Errorf("micrognosis: read %s: %w", m.name, err)
		}

		// MAR stores the CRC-16/ARC of the compressed stream payload.
		if gotCRC := crc16.ChecksumARC(raw); gotCRC != m.crc16 {
			return fmt.Errorf("micrognosis: %s CRC-16 mismatch: got 0x%04X, want 0x%04X", m.name, gotCRC, m.crc16)
		}

		var data []byte
		switch m.method {
		case "-lh0-":
			data = raw
		case "-ah0-":
			data, err = decodeAH0(raw, m.origSize)
			if err != nil {
				return fmt.Errorf("micrognosis: decode -ah0- %s: %w", m.name, err)
			}
		case "-hf0-":
			data, err = decodeHF0(raw, m.origSize)
			if err != nil {
				return fmt.Errorf("micrognosis: decode -hf0- %s: %w", m.name, err)
			}
		case "-ari-":
			data, err = decodeARI(raw, m.origSize)
			if err != nil {
				return fmt.Errorf("micrognosis: decode -ari- %s: %w", m.name, err)
			}
		case "-lh4-":
			var buf bytes.Buffer
			if err := lzhuf.DecodeLH5x(bytes.NewReader(raw), &buf, int64(m.origSize), lzhuf.VariantLH4, 0x20, false); err != nil {
				return fmt.Errorf("micrognosis: decode -lh4- %s: %w", m.name, err)
			}
			data = buf.Bytes()
		case "-lh5-":
			var buf bytes.Buffer
			if err := lzhuf.DecodeLH5x(bytes.NewReader(raw), &buf, int64(m.origSize), lzhuf.VariantLH5, 0x20, false); err != nil {
				return fmt.Errorf("micrognosis: decode -lh5- %s: %w", m.name, err)
			}
			data = buf.Bytes()
		default:
			return fmt.Errorf("micrognosis: unsupported method %q for %s", m.method, m.name)
		}

		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("micrognosis: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

// --- Mark Nelson AHUFF.C (-ah0-) ---

const (
	ahSymbolCount = 258 // 0..255 + EOF (256) + ESCAPE (257)
	ahNodeTableSz = ahSymbolCount*2 - 1
	ahRootNode    = 0
	ahMaxWeight   = 0x8000
)

type ahNode struct {
	weight     uint32
	parent     int
	childIsBuf bool // true when child holds a symbol (leaf), false when child holds left-child index
	child      int
}

type ahTree struct {
	leaf         [ahSymbolCount]int
	nextFreeNode int
	nodes        [ahNodeTableSz]ahNode
}

func newAHTree() *ahTree {
	t := &ahTree{}
	for i := range t.leaf {
		t.leaf[i] = -1
	}
	t.nodes[ahRootNode] = ahNode{child: ahRootNode + 1, childIsBuf: false, weight: 2, parent: -1}
	t.nodes[ahRootNode+1] = ahNode{child: marEOF, childIsBuf: true, weight: 1, parent: ahRootNode}
	t.leaf[marEOF] = ahRootNode + 1
	t.nodes[ahRootNode+2] = ahNode{child: marEscape, childIsBuf: true, weight: 1, parent: ahRootNode}
	t.leaf[marEscape] = ahRootNode + 2
	t.nextFreeNode = ahRootNode + 3
	return t
}

func (t *ahTree) rebuildTree() {
	j := t.nextFreeNode - 1
	for i := j; i >= ahRootNode; i-- {
		if t.nodes[i].childIsBuf {
			t.nodes[j] = t.nodes[i]
			t.nodes[j].weight = (t.nodes[j].weight + 1) / 2
			j--
		}
	}
	for i := t.nextFreeNode - 2; j >= ahRootNode; i, j = i-2, j-1 {
		k := i + 1
		t.nodes[j].weight = t.nodes[i].weight + t.nodes[k].weight
		weight := t.nodes[j].weight
		t.nodes[j].childIsBuf = false
		for k = j + 1; weight < t.nodes[k].weight; k++ {
		}
		k--
		copy(t.nodes[j:k], t.nodes[j+1:k+1])
		t.nodes[k].weight = weight
		t.nodes[k].child = i
		t.nodes[k].childIsBuf = false
	}
	for i := t.nextFreeNode - 1; i >= ahRootNode; i-- {
		k := t.nodes[i].child
		if t.nodes[i].childIsBuf {
			t.leaf[k] = i
		} else {
			t.nodes[k].parent = i
			t.nodes[k+1].parent = i
		}
	}
}

func (t *ahTree) swapNodes(i, j int) {
	if t.nodes[i].childIsBuf {
		t.leaf[t.nodes[i].child] = j
	} else {
		t.nodes[t.nodes[i].child].parent = j
		t.nodes[t.nodes[i].child+1].parent = j
	}
	if t.nodes[j].childIsBuf {
		t.leaf[t.nodes[j].child] = i
	} else {
		t.nodes[t.nodes[j].child].parent = i
		t.nodes[t.nodes[j].child+1].parent = i
	}
	temp := t.nodes[i]
	t.nodes[i] = t.nodes[j]
	t.nodes[i].parent = temp.parent
	temp.parent = t.nodes[j].parent
	t.nodes[j] = temp
}

func (t *ahTree) addNewNode(c int) {
	lightestNode := t.nextFreeNode - 1
	newNode := t.nextFreeNode
	zeroWeightNode := t.nextFreeNode + 1
	t.nextFreeNode += 2

	t.nodes[newNode] = t.nodes[lightestNode]
	t.nodes[newNode].parent = lightestNode
	t.leaf[t.nodes[newNode].child] = newNode

	t.nodes[lightestNode].child = newNode
	t.nodes[lightestNode].childIsBuf = false

	t.nodes[zeroWeightNode].child = c
	t.nodes[zeroWeightNode].childIsBuf = true
	t.nodes[zeroWeightNode].weight = 0
	t.nodes[zeroWeightNode].parent = lightestNode
	t.leaf[c] = zeroWeightNode
}

func (t *ahTree) updateModel(c int) {
	if t.nodes[ahRootNode].weight == ahMaxWeight {
		t.rebuildTree()
	}
	currentNode := t.leaf[c]
	for currentNode != -1 {
		t.nodes[currentNode].weight++
		var newNode int
		for newNode = currentNode; newNode > ahRootNode; newNode-- {
			if t.nodes[newNode-1].weight >= t.nodes[currentNode].weight {
				break
			}
		}
		if currentNode != newNode {
			t.swapNodes(currentNode, newNode)
			currentNode = newNode
		}
		currentNode = t.nodes[currentNode].parent
	}
}

func decodeAH0(src []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 && len(src) == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	t := newAHTree()
	br := bitreader.NewMSB(bytes.NewReader(src))
	out := make([]byte, 0, initCap)

	for {
		cur := ahRootNode
		for !t.nodes[cur].childIsBuf {
			b, err := br.ReadBit()
			if err != nil {
				return nil, err
			}
			cur = t.nodes[cur].child + int(b)
		}
		c := t.nodes[cur].child
		if c == marEscape {
			v, err := br.ReadBits(8)
			if err != nil {
				return nil, err
			}
			c = int(v)
			t.addNewNode(c)
		}
		if c == marEOF {
			break
		}
		out = append(out, byte(c))
		if uint32(len(out)) > origSize {
			return nil, fmt.Errorf("output exceeded expected size %d", origSize)
		}
		t.updateModel(c)
	}
	return out, nil
}

// --- Shared Mark Nelson input_counts() for -hf0- and -ari- ---

func readNelsonCounts(src []byte) ([256]uint32, int, error) {
	var counts [256]uint32
	if len(src) < 1 {
		return counts, 0, io.ErrUnexpectedEOF
	}
	pos := 0
	first := int(src[pos])
	pos++
	if pos >= len(src) {
		return counts, 0, io.ErrUnexpectedEOF
	}
	last := int(src[pos])
	pos++
	for {
		if last < first || pos+(last-first+1) > len(src) {
			return counts, 0, fmt.Errorf("invalid frequency table range %d..%d", first, last)
		}
		for i := first; i <= last; i++ {
			counts[i] = uint32(src[pos])
			pos++
		}
		if pos >= len(src) {
			return counts, 0, io.ErrUnexpectedEOF
		}
		first = int(src[pos])
		pos++
		if first == 0 {
			break
		}
		if pos >= len(src) {
			return counts, 0, io.ErrUnexpectedEOF
		}
		last = int(src[pos])
		pos++
	}
	return counts, pos, nil
}

// --- Mark Nelson HUFF.C (-hf0-) ---

type hfNode struct {
	count  uint32
	child0 int
	child1 int
}

func decodeHF0(src []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 && len(src) == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	counts, pos, err := readNelsonCounts(src)
	if err != nil {
		return nil, err
	}

	var nodes [514]hfNode
	for i := 0; i < 256; i++ {
		nodes[i].count = counts[i]
	}
	nodes[marEOF].count = 1
	nodes[513].count = 0xFFFFFFFF

	nextFree := marEOF + 1
	for {
		min1 := 513
		min2 := 513
		for i := 0; i < nextFree; i++ {
			if nodes[i].count != 0 {
				if nodes[i].count < nodes[min1].count {
					min2 = min1
					min1 = i
				} else if nodes[i].count < nodes[min2].count {
					min2 = i
				}
			}
		}
		if min2 == 513 {
			break
		}
		nodes[nextFree].count = nodes[min1].count + nodes[min2].count
		nodes[nextFree].child0 = min1
		nodes[nextFree].child1 = min2
		nodes[min1].count = 0
		nodes[min2].count = 0
		nextFree++
	}
	root := nextFree - 1

	br := bitreader.NewMSB(bytes.NewReader(src[pos:]))
	out := make([]byte, 0, initCap)
	for {
		node := root
		for node > marEOF {
			b, err := br.ReadBit()
			if err != nil {
				return nil, err
			}
			if b != 0 {
				node = nodes[node].child1
			} else {
				node = nodes[node].child0
			}
		}
		if node == marEOF {
			break
		}
		out = append(out, byte(node))
		if uint32(len(out)) > origSize {
			return nil, fmt.Errorf("output exceeded expected size %d", origSize)
		}
	}
	return out, nil
}

// --- Mark Nelson ARITH.C (-ari-) ---

func decodeARI(src []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 && len(src) == 0 {
		return nil, nil
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	counts, pos, err := readNelsonCounts(src)
	if err != nil {
		return nil, err
	}

	var totals [258]uint32
	totals[0] = 0
	for i := 0; i < 256; i++ {
		totals[i+1] = totals[i] + counts[i]
	}
	totals[257] = totals[256] + 1 // END_OF_STREAM symbol 256 has weight 1
	scale := totals[257]
	if scale == 0 || scale > 0x3FFF {
		return nil, fmt.Errorf("invalid arithmetic total scale %d", scale)
	}

	br := bitreader.NewMSB(bytes.NewReader(src[pos:]))
	readBitZero := func() uint16 {
		b, err := br.ReadBit()
		if err != nil {
			return 0
		}
		return uint16(b)
	}

	var code uint16
	for i := 0; i < 16; i++ {
		code = (code << 1) | readBitZero()
	}
	low := uint16(0)
	high := uint16(0xFFFF)

	out := make([]byte, 0, initCap)
	for {
		rng := uint32(high-low) + 1
		count := ((uint32(code-low)+1)*scale - 1) / rng

		// Locate symbol such that totals[sym] <= count < totals[sym+1].
		sym := 256
		for sym > 0 && count < totals[sym] {
			sym--
		}
		if sym == marEOF {
			break
		}
		out = append(out, byte(sym))
		if uint32(len(out)) > origSize {
			return nil, fmt.Errorf("output exceeded expected size %d", origSize)
		}

		high = low + uint16((rng*totals[sym+1])/scale-1)
		low = low + uint16((rng*totals[sym])/scale)

		for {
			if (high & 0x8000) == (low & 0x8000) {
				// Shift out matching MSB.
			} else if (low&0x4000) != 0 && (high&0x4000) == 0 {
				// Underflow renormalization.
				code ^= 0x4000
				low &= 0x3FFF
				high |= 0x4000
			} else {
				break
			}
			low <<= 1
			high = (high << 1) | 1
			code = (code << 1) | readBitZero()
		}
	}
	return out, nil
}

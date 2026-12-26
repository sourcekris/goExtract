package c64arc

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
	sectorSize  = 254
	maxMembers  = 4096
	maxMode5Len = 16 * 1024 * 1024 // generous cap for 1-pass crunch unknown size
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Commodore 64/128 Chris Smeets ARC and
// Self-Dissolving Archive (.arc, .sda) files, supporting Store (0), Pack RLE (1),
// Squeeze Huffman (2), Crunch LZW+RLE (3), Squash Huffman+RLE (4), and 1-pass
// Crunch (5).
type Format struct{}

func (f *Format) ID() string           { return "c64arc" }
func (f *Format) Name() string         { return "Commodore 64 ARC/SDA" }
func (f *Format) Extensions() []string { return []string{"arc", "sda"} }
func (f *Format) Headerless() bool     { return false }

type arcMember struct {
	version    byte
	mode       byte
	fileType   byte
	name       string
	origSize   int64
	blocks     int64
	check      uint16
	modTime    time.Time
	ctrl       byte
	filePos    int64
	payloadOff int64
	huffRoot   *huffNode
	data       []byte
}

func modeName(m byte) string {
	switch m {
	case 0:
		return "Store"
	case 1:
		return "Pack (RLE)"
	case 2:
		return "Squeeze (Huffman)"
	case 3:
		return "Crunch (LZW+RLE)"
	case 4:
		return "Squash (Huff+RLE)"
	case 5:
		return "Crunch-1Pass (LZW+RLE)"
	default:
		return fmt.Sprintf("Mode %d", m)
	}
}

func cbmTypeName(t byte) (string, bool) {
	switch t {
	case 'S':
		return "SEQ", true
	case 'P':
		return "PRG", true
	case 'U':
		return "USR", true
	case 'R':
		return "REL", true
	default:
		return "", false
	}
}

func cleanC64Name(raw []byte) (string, bool) {
	if len(raw) == 0 || len(raw) > 16 {
		return "", false
	}
	raw = bytes.TrimRight(raw, "\xa0 ")
	if len(raw) == 0 {
		return "", false
	}
	out := make([]byte, 0, len(raw))
	for _, b := range raw {
		switch {
		case b >= 0x20 && b <= 0x7E:
			out = append(out, b)
		case b >= 0xC1 && b <= 0xDA:
			out = append(out, b-0xC1+'a')
		case b == 0xA0:
			out = append(out, ' ')
		default:
			return "", false
		}
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "", false
	}
	return s, true
}

// bitStream mirrors Chris Smeets' unarc.c BitBuf (LSB-first bit extraction
// from each byte, exact byte tracking).
type bitStream struct {
	data   []byte
	pos    int
	bitBuf uint32
}

func newBitStream(data []byte) *bitStream {
	return &bitStream{data: data, bitBuf: 2}
}

func (b *bitStream) getByte() (byte, bool) {
	if b.pos >= len(b.data) {
		return 0, false
	}
	v := b.data[b.pos]
	b.pos++
	return v, true
}

func (b *bitStream) getBit() (uint32, bool) {
	b.bitBuf >>= 1
	if b.bitBuf == 1 {
		v, ok := b.getByte()
		if !ok {
			return 0, false
		}
		b.bitBuf = uint32(v) | 0x0100
	}
	return b.bitBuf & 1, true
}

type huffNode struct {
	left   *huffNode
	right  *huffNode
	isLeaf bool
	val    byte
}

func readHuffTree(bs *bitStream) (*huffNode, error) {
	root := &huffNode{}
	count := 0
	for sym := 0; sym < 256; sym++ {
		var codeLen uint32
		for i := uint(0); i < 5; i++ {
			bit, ok := bs.getBit()
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			codeLen |= bit << i
		}
		if codeLen > 24 {
			return nil, fmt.Errorf("c64arc: huffman code length %d > 24", codeLen)
		}
		if codeLen == 0 {
			continue
		}
		count++
		cur := root
		for i := uint32(0); i < codeLen; i++ {
			bit, ok := bs.getBit()
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			if bit == 0 {
				if cur.left == nil {
					cur.left = &huffNode{}
				}
				cur = cur.left
			} else {
				if cur.right == nil {
					cur.right = &huffNode{}
				}
				cur = cur.right
			}
		}
		cur.isLeaf = true
		cur.val = byte(sym)
	}
	if count == 0 {
		return nil, errors.New("c64arc: empty huffman table")
	}
	return root, nil
}

func (n *huffNode) decode(bs *bitStream) (byte, bool) {
	cur := n
	for cur != nil && !cur.isLeaf {
		bit, ok := bs.getBit()
		if !ok {
			return 0, false
		}
		if bit == 0 {
			cur = cur.left
		} else {
			cur = cur.right
		}
	}
	if cur == nil {
		return 0, false
	}
	return cur.val, true
}

// crunchDecoder implements C64 ARC 9..12-bit LZW (modes 3 and 5).
type crunchDecoder struct {
	bs       *bitStream
	mode     byte
	filePos  int64
	baseOff  int64
	prefix   [4096]uint16
	ext      [4096]byte
	stack    [4096]byte
	sp       int
	state    int
	cdlen    int
	wtcl     int
	wttcl    int
	ncodes   int
	oldcode  int
	incode   int
	finchar  byte
	kay      byte
	eof      bool
	eofCheck uint16
	eofSize  int64
	eofBlks  int64
}

func newCrunchDecoder(bs *bitStream, mode byte, filePos, baseOff int64) *crunchDecoder {
	return &crunchDecoder{
		bs:      bs,
		mode:    mode,
		filePos: filePos,
		baseOff: baseOff,
		cdlen:   9,
		wtcl:    256,
		wttcl:   254,
		ncodes:  258,
	}
}

func (c *crunchDecoder) getCode() (int, bool) {
	code := 0
	for i := 0; i < c.cdlen; i++ {
		bit, ok := c.bs.getBit()
		if !ok {
			c.eof = true
			return 0, false
		}
		code = (code << 1) | int(bit)
	}
	if code == 256 && c.mode == 5 {
		var chk uint16
		for i := 0; i < 16; i++ {
			bit, ok := c.bs.getBit()
			if !ok {
				break
			}
			chk = (chk << 1) | uint16(bit)
		}
		var sz uint32
		for i := 0; i < 24; i++ {
			bit, ok := c.bs.getBit()
			if !ok {
				break
			}
			sz = (sz << 1) | bit
		}
		for i := 0; i < 16; i++ {
			_, _ = c.bs.getBit()
		}
		c.eofCheck = chk
		c.eofSize = int64(sz)
		consumed := (c.baseOff + int64(c.bs.pos)) - c.filePos
		c.eofBlks = (consumed + sectorSize - 1) / sectorSize
		if c.eofBlks < 1 {
			c.eofBlks = 1
		}
	}
	if c.cdlen < 12 {
		c.wttcl--
		if c.wttcl == 0 {
			c.wtcl <<= 1
			c.cdlen++
			c.wttcl = c.wtcl
		}
	}
	return code, true
}

func (c *crunchDecoder) nextByte() (byte, bool) {
	for {
		if c.eof {
			return 0, false
		}
		switch c.state {
		case 0:
			code, ok := c.getCode()
			if !ok || code == 256 || code > 255 {
				c.eof = true
				return 0, false
			}
			c.oldcode = code
			c.kay = byte(code)
			c.finchar = c.kay
			c.state = 1
			return c.kay, true

		case 1:
			incode, ok := c.getCode()
			if !ok || incode == 256 {
				c.eof = true
				return 0, false
			}
			code := incode
			if incode >= c.ncodes {
				if incode > c.ncodes {
					c.eof = true
					return 0, false
				}
				c.kay = c.finchar
				if c.sp >= len(c.stack) {
					c.eof = true
					return 0, false
				}
				c.stack[c.sp] = c.kay
				c.sp++
				code = c.oldcode
				incode = c.ncodes
			}
			c.incode = incode
			for code > 255 {
				if code >= len(c.prefix) || c.sp >= len(c.stack) {
					c.eof = true
					return 0, false
				}
				c.stack[c.sp] = c.ext[code]
				c.sp++
				code = int(c.prefix[code])
			}
			c.finchar = byte(code)
			c.kay = c.finchar
			c.state = 2
			return c.kay, true

		case 2:
			if c.sp > 0 {
				c.sp--
				return c.stack[c.sp], true
			}
			if c.ncodes < 4096 {
				c.prefix[c.ncodes] = uint16(c.oldcode)
				c.ext[c.ncodes] = c.kay
				c.ncodes++
			}
			c.oldcode = c.incode
			c.state = 1
		}
	}
}

func detectStartPos(r io.ReaderAt, size int64) (startPos int64, isSDA bool, err error) {
	if size < 14 {
		return 0, false, errors.New("c64arc: file too small")
	}
	var head [10]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return 0, false, err
	}
	if head[0] == 2 {
		return 0, false, nil
	}
	if head[0] != 1 {
		return 0, false, errors.New("c64arc: invalid leading version byte")
	}
	// Check for Self-Dissolving Archive (BASIC SYS stub: byte[6] == 0x9E).
	if head[6] == 0x9E {
		lineNum := binary.LittleEndian.Uint16(head[4:6])
		if lineNum < 7 {
			return 0, false, errors.New("c64arc: invalid SDA line number")
		}
		skip := int64(lineNum-6) * sectorSize
		if lineNum == 15 && head[8] == '7' {
			skip--
		}
		if skip <= 0 || skip >= size {
			return 0, false, errors.New("c64arc: SDA offset out of range")
		}
		return skip, true, nil
	}
	return 0, false, nil
}

func decodeMemberAt(r io.ReaderAt, size, filePos int64, decodePayload bool) (arcMember, int64, error) {
	if filePos+12 > size {
		return arcMember{}, 0, io.EOF
	}
	var fixed [11]byte
	if _, err := r.ReadAt(fixed[:], filePos); err != nil {
		return arcMember{}, 0, err
	}
	ver := fixed[0]
	mode := fixed[1]
	if ver != 1 && ver != 2 {
		return arcMember{}, 0, fmt.Errorf("c64arc: invalid version %d", ver)
	}
	if (ver == 1 && mode > 2) || mode > 5 {
		return arcMember{}, 0, fmt.Errorf("c64arc: invalid mode %d for v%d", mode, ver)
	}
	check := binary.LittleEndian.Uint16(fixed[2:4])
	origSize := int64(fixed[4]) | (int64(fixed[5]) << 8) | (int64(fixed[6]) << 16)
	blocks := int64(binary.LittleEndian.Uint16(fixed[7:9]))
	fileType := fixed[9]
	if _, ok := cbmTypeName(fileType); !ok {
		return arcMember{}, 0, fmt.Errorf("c64arc: invalid CBM type 0x%02X", fileType)
	}
	fnLen := int(fixed[10])
	if fnLen < 1 || fnLen > 16 {
		return arcMember{}, 0, fmt.Errorf("c64arc: invalid filename length %d", fnLen)
	}

	hdrTailLen := fnLen
	if ver == 2 {
		hdrTailLen += 3 // rl (1) + dosDate (2)
	}
	if mode == 1 {
		hdrTailLen++ // ctrl byte
	}
	if filePos+11+int64(hdrTailLen) > size {
		return arcMember{}, 0, errors.New("c64arc: truncated member header")
	}
	tail := make([]byte, hdrTailLen)
	if _, err := r.ReadAt(tail, filePos+11); err != nil {
		return arcMember{}, 0, err
	}
	name, ok := cleanC64Name(tail[:fnLen])
	if !ok {
		return arcMember{}, 0, errors.New("c64arc: invalid filename bytes")
	}
	off := fnLen
	var modTime time.Time
	if ver == 2 {
		// tail[off] is record length
		dosDate := binary.LittleEndian.Uint16(tail[off+1 : off+3])
		modTime = archtime.FromDOSParts(dosDate, 0)
		off += 3
	}
	ctrl := byte(0xFE)
	if mode == 1 {
		ctrl = tail[off]
		off++
	}
	payloadOff := filePos + 11 + int64(off)

	if mode != 5 {
		if blocks < 1 {
			return arcMember{}, 0, errors.New("c64arc: invalid block count 0")
		}
		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return arcMember{}, 0, fmt.Errorf("c64arc: %w", err)
		}
	}

	// Determine readable slice for this member's compressed payload.
	availEnd := size
	if mode != 5 {
		end := filePos + blocks*sectorSize
		if end > size {
			// Final member may omit trailing sector padding, but must still hold payload.
			if mode == 0 && payloadOff+origSize > size {
				return arcMember{}, 0, errors.New("c64arc: stored member truncated")
			}
		} else {
			availEnd = end
		}
	}
	if payloadOff > availEnd {
		return arcMember{}, 0, errors.New("c64arc: payload offset exceeds block boundary")
	}

	m := arcMember{
		version:    ver,
		mode:       mode,
		fileType:   fileType,
		name:       name,
		origSize:   origSize,
		blocks:     blocks,
		check:      check,
		modTime:    modTime,
		ctrl:       ctrl,
		filePos:    filePos,
		payloadOff: payloadOff,
	}

	if !decodePayload && mode != 5 {
		return m, filePos + blocks*sectorSize, nil
	}

	raw, err := archiveutil.ReadSlice(r, size, payloadOff, availEnd-payloadOff)
	if err != nil {
		return arcMember{}, 0, err
	}
	bs := newBitStream(raw)

	var nextRaw func() (byte, bool)
	var crunch *crunchDecoder
	switch mode {
	case 0, 1:
		nextRaw = bs.getByte
	case 2, 4:
		tree, err := readHuffTree(bs)
		if err != nil {
			return arcMember{}, 0, err
		}
		nextRaw = func() (byte, bool) { return tree.decode(bs) }
	case 3, 5:
		crunch = newCrunchDecoder(bs, mode, filePos, payloadOff)
		nextRaw = crunch.nextByte
	}

	targetLen := origSize
	if mode == 5 {
		targetLen = maxMode5Len
	}
	var out []byte
	if mode != 5 {
		out, err = archiveutil.AllocOutput(origSize)
		if err != nil {
			return arcMember{}, 0, err
		}
		out = out[:0]
	} else {
		out = make([]byte, 0, 4096)
	}

	var sum uint16
	var crc2 byte
	addByte := func(b byte) {
		out = append(out, b)
		if ver == 1 {
			sum += uint16(b)
		} else {
			crc2++
			sum += uint16(b ^ crc2)
		}
	}

	usesRLE := mode != 0 && mode != 2
	for int64(len(out)) < targetLen {
		c, ok := nextRaw()
		if !ok {
			break
		}
		if usesRLE && c == ctrl {
			cntB, ok := nextRaw()
			if !ok {
				break
			}
			val, ok := nextRaw()
			if !ok {
				break
			}
			cnt := int(cntB)
			if cnt == 0 {
				if ver == 1 {
					cnt = 255
				} else {
					cnt = 256
				}
			}
			for k := 0; k < cnt && int64(len(out)) < targetLen; k++ {
				addByte(val)
			}
			continue
		}
		addByte(c)
	}

	if mode == 5 && crunch != nil {
		// Consume EOF code if not yet seen.
		if !crunch.eof {
			_, _ = crunch.nextByte()
		}
		m.check = crunch.eofCheck
		m.origSize = crunch.eofSize
		m.blocks = crunch.eofBlks
	}

	if int64(len(out)) != m.origSize {
		return arcMember{}, 0, fmt.Errorf("c64arc: member %q size mismatch (expected %d, got %d)", name, m.origSize, len(out))
	}
	if sum != m.check {
		return arcMember{}, 0, fmt.Errorf("c64arc: member %q checksum mismatch (expected %04X, got %04X)", name, m.check, sum)
	}
	m.data = out
	return m, filePos + m.blocks*sectorSize, nil
}

func parseArchive(r io.ReaderAt, size int64, decodeAll bool) (variant string, members []arcMember, err error) {
	startPos, isSDA, err := detectStartPos(r, size)
	if err != nil {
		return "", nil, err
	}

	pos := startPos
	for len(members) < maxMembers && pos < size {
		// Always decode & checksum-verify the first member so Probe() has zero false positives.
		mustDecode := decodeAll || len(members) == 0
		m, nextPos, err := decodeMemberAt(r, size, pos, mustDecode)
		if err != nil {
			if len(members) == 0 {
				return "", nil, err
			}
			// Trailing XMODEM/sector padding after last valid member.
			break
		}
		members = append(members, m)
		if nextPos <= pos {
			break
		}
		pos = nextPos
	}

	if len(members) == 0 {
		return "", nil, errors.New("c64arc: no valid members found")
	}
	if isSDA {
		variant = fmt.Sprintf("C64 SDA v%d", members[0].version)
	} else {
		variant = fmt.Sprintf("C64 ARC v%d", members[0].version)
	}
	return variant, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	variant, members, err := parseArchive(r, size, false)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseArchive(r, size, false)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		tName, _ := cbmTypeName(m.fileType)
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.blocks * sectorSize,
			ModTime:        m.modTime,
			Method:         fmt.Sprintf("%s (%s)", modeName(m.mode), tName),
			CRC:            uint32(m.check),
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, members, err := parseArchive(r, size, true)
	if err != nil {
		return err
	}
	for _, m := range members {
		tName, _ := cbmTypeName(m.fileType)
		entry := format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.blocks * sectorSize,
			ModTime:        m.modTime,
			Method:         fmt.Sprintf("%s (%s)", modeName(m.mode), tName),
			CRC:            uint32(m.check),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(m.data)); err != nil {
			return err
		}
	}
	return nil
}

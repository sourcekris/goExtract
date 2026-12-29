package uha

import (
	"errors"
	"fmt"
)

// UHARC 0.2 Core 3 decompressor (methods 8..43: Fenwick-tree PPM/LZ + range coder
// + built-in multimedia delta literal predictor).

var (
	d3CtlInit = [13]uint16{
		0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A, 0x000B, 0x000C,
	}
	d3StateInit = [5]uint16{0x0000, 0x0001, 0x0002, 0x0C00, 0x2000}
	d3LenInit   = [23]uint16{
		0x0000, 0x0010, 0x0018, 0x0028, 0x0038, 0x0058, 0x007C, 0x00CC, 0x0130, 0x018C, 0x0244, 0x02EF,
		0x0401, 0x04C9, 0x05CD, 0x071F, 0x08E1, 0x0B39, 0x0E59, 0x1241, 0x17B9, 0x2119, 0x2710,
	}
	d3DModelInit = [45]uint16{
		0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
		0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
		0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
		0x0000, 0x0200, 0x0400, 0x0600, 0x0800, 0x0A00, 0x0C00, 0x0E00, 0x1000,
	}
	d3LenClassInit = [4]uint16{0x0000, 0x0780, 0x0C80, 0x0F00}
	d3SmallInit    = [4]uint16{0x1000, 0x0000, 0x1194, 0x238C}
	d3D2Init       = [14]uint16{
		0x0000, 0x0190, 0x0352, 0x0546, 0x076C, 0x09C4, 0x0C4E, 0x0F0A, 0x11F8, 0x1518, 0x186A, 0x1BEE,
		0x1FA4, 0x238C,
	}
	d3LenBase = [22]byte{
		0xFF, 0xBF, 0x7F, 0x5F, 0x3F, 0x2F, 0x1F, 0x17, 0x13, 0x0F, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08,
		0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
	}
	d3LenBits = [22]byte{
		0x00, 0x40, 0x40, 0x20, 0x20, 0x10, 0x10, 0x08, 0x04, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	d3DE8 = [16]byte{0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0}
	d3DF8 = [256]byte{
		0x00, 0x01, 0x01, 0x02, 0x02, 0x02, 0x03, 0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04, 0x04,
		0x04, 0x04, 0x04, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05,
		0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
		0x06, 0x06, 0x06, 0x06, 0x06, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
		0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
		0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x0A, 0x0A, 0x0A, 0x0A,
		0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A,
		0x0A, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0C, 0x0C,
		0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0E, 0x0E, 0x0E, 0x0F, 0x0F,
	}
	d3EF8 = [256]byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x07, 0x08, 0x08, 0x09, 0x09, 0x0A, 0x0A, 0x0A,
		0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0D, 0x0D, 0x0D,
		0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E,
		0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0F,
		0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,
		0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,
		0x0F, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
		0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
		0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
		0x11, 0x11, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12,
		0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x13, 0x13, 0x13, 0x13, 0x13, 0x13, 0x13, 0x13, 0x13,
		0x13, 0x13, 0x13, 0x13, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x15, 0x15, 0x15, 0x15,
		0x15, 0x16, 0x16, 0x16, 0x17, 0x17, 0x18, 0x18, 0x19, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
	}
	d3Excl     = [16]byte{0, 0, 1, 2, 2, 0, 0, 1, 4, 2, 0, 0, 6, 4, 2, 0}
	d3DB       = [4]uint32{0, 5, 8, 16}
	d3DistBase = [44]uint32{
		0x001E0000, 0x001C0000, 0x001A0000, 0x00180000, 0x00160000, 0x00140000,
		0x00120000, 0x00100000, 0x000E0000, 0x000C0000, 0x000A0000, 0x00080000,
		0x00060000, 0x00040000, 0x00030000, 0x00020000, 0x00018000, 0x00010000,
		0x0000C000, 0x00008000, 0x00006000, 0x00004000, 0x00003000, 0x00002000,
		0x00001800, 0x00001000, 0x00000C00, 0x00000800, 0x00000600, 0x00000400,
		0x00000300, 0x00000200, 0x00000100, 0x00000080, 0x00000040, 0x00000020,
		0x00000010, 0x00000008, 0x00000004, 0x00000002, 0x00000001, 0x00000003,
		0x00000001, 0x00000000,
	}
	d3DistSpan = [40]uint32{
		0x00020000, 0x00020000, 0x00020000, 0x00020000, 0x00020000, 0x00020000,
		0x00020000, 0x00020000, 0x00020000, 0x00020000, 0x00020000, 0x00020000,
		0x00020000, 0x00020000, 0x00010000, 0x00010000, 0x00008000, 0x00008000,
		0x00004000, 0x00004000, 0x00002000, 0x00002000, 0x00001000, 0x00001000,
		0x00000800, 0x00000800, 0x00000400, 0x00000400, 0x00000200, 0x00000200,
		0x00000100, 0x00000100, 0x00000100, 0x00000080, 0x00000040, 0x00000020,
		0x00000010, 0x00000008, 0x00000004, 0x00000002,
	}
	d3FillThr = [37]uint32{
		0xFFFFFFFF, 0x001E0000, 0x001C0000, 0x001A0000, 0x00180000, 0x00160000,
		0x00140000, 0x00120000, 0x00100000, 0x000E0000, 0x000C0000, 0x000A0000,
		0x00080000, 0x00060000, 0x00040000, 0x00030000, 0x00020000, 0x00018000,
		0x00010000, 0x0000C000, 0x00008000, 0x00006000, 0x00004000, 0x00003000,
		0x00002000, 0x00001800, 0x00001000, 0x00000C00, 0x00000800, 0x00000600,
		0x00000400, 0x00000300, 0x00000200, 0x00000100, 0x00000080, 0x00000040,
		0x00000020,
	}
	d3IncTab = [4]uint16{2, 8, 32, 128}
)

type uha02Dec3 struct {
	in      []byte
	inPos   int
	curByte byte
	bitMask byte

	out      []byte
	outTotal uint32
	outExp   uint32
	err      error

	code, rangeV       uint32
	rtotal, rlow, rhi  uint32

	tree     []uint16 // 256 * 256
	freq     []uint16 // 256 * 256
	state    [8][5]uint16
	lenA     [23]uint16
	lenB     [23]uint16
	dmodel   [45]uint16
	smallm   [4]uint16
	d2       [14]uint16
	lenclass [4]uint16

	distlist [16]uint32
	dict     []byte
	dictSize uint32
	dictWrap uint32
	dictMask uint32
	ringPos  uint32
	ringFill uint32

	hash     uint32
	counter  uint32
	matchPos uint32
	listMax  uint32
	classMax uint32

	stateIdx  byte
	prevCtx   byte
	lastOut   byte
	lastSym   byte
	mode      byte
	db        byte
	order     byte
	prevOrder byte
	flag7     bool
	rawLit    bool
	excLit    bool
	lenSel    byte
	lenVal    byte
	fillIdx   byte
}

func (c *uha02Dec3) bit() uint32 {
	if c.bitMask == 0 {
		if c.inPos >= len(c.in) {
			c.err = errors.New("uha: v0.2 core3 truncated input")
			return 0
		}
		c.curByte = c.in[c.inPos]
		c.inPos++
		c.bitMask = 0x80
	}
	var b uint32
	if (c.curByte & c.bitMask) != 0 {
		b = 1
	}
	c.bitMask >>= 1
	return b
}

func (c *uha02Dec3) outByte(b byte) {
	if c.outTotal < c.outExp {
		c.out[c.outTotal] = b
	}
	c.outTotal++
}

func (c *uha02Dec3) fillOut(b byte, n uint32) {
	if c.outTotal < c.outExp {
		take := n
		if rem := c.outExp - c.outTotal; take > rem {
			take = rem
		}
		end := c.outTotal + take
		for i := c.outTotal; i < end; i++ {
			c.out[i] = b
		}
	}
	c.outTotal += n
}

func (c *uha02Dec3) rget(total uint32) uint32 {
	if total == 0 || c.rangeV == 0 {
		c.err = errors.New("uha: v0.2 core3 range error")
		return 0
	}
	num := (c.code+1)*total - 1
	return num / c.rangeV
}

func (c *uha02Dec3) rupd() {
	if c.rtotal == 0 || c.rangeV == 0 {
		c.err = errors.New("uha: v0.2 core3 range error")
		return
	}
	r := c.rangeV
	lo := (c.rlow * r) / c.rtotal
	c.code -= lo
	hi := (c.rhi * r) / c.rtotal
	span := hi - lo
	for span <= 0x8000 {
		b := c.bit()
		span <<= 1
		c.code = (c.code << 1) + b
		if c.err != nil {
			return
		}
	}
	c.rangeV = span
}

func (c *uha02Dec3) decTree(w []uint16) byte {
	total := w[0]
	edx := uint32(total)
	v := c.rget(edx)
	var idx uint32
	var sym byte
	if d0 := uint32(uint16(edx - uint32(w[128]))); v < d0 {
		idx = 128
		sym = 0x80
		edx = d0
	}
	step := uint32(64)
	mask := byte(0x40)
	for i := 0; i < 7; i++ {
		di := uint32(uint16(edx - uint32(w[idx+step])))
		if v < di {
			idx += step
			sym |= mask
			edx = di
		}
		step >>= 1
		mask >>= 1
	}
	c.rhi = edx & 0xFFFF
	if sym == 0xFF {
		c.rlow = 0
	} else if (sym & 1) == 0 {
		c.rlow = uint32(uint16(edx - uint32(w[idx+1])))
	} else {
		c2 := uint32(sym) + 1
		var p uint32
		val := uint32(total)
		m := uint32(0x80)
		for i := 0; i < 8; i++ {
			if (c2 & m) != 0 {
				p += m
				val = uint32(uint16(val - uint32(w[p])))
			}
			m >>= 1
		}
		c.rlow = val & 0xFFFF
	}
	c.rtotal = uint32(total)
	return sym
}

func (c *uha02Dec3) decTree2(w []uint16) byte {
	edx := uint32(uint16(w[0] - w[128]))
	total := uint16(edx)
	v := c.rget(edx)
	idx := uint32(128)
	sym := byte(0x80)
	if di := uint32(uint16(edx - uint32(w[192]))); v < di {
		sym = 0xC0
		idx += 64
		edx = di
	}
	step := uint32(32)
	mask := byte(0x20)
	for i := 0; i < 6; i++ {
		di := uint32(uint16(edx - uint32(w[idx+step])))
		if v < di {
			idx += step
			sym |= mask
			edx = di
		}
		step >>= 1
		mask >>= 1
	}
	c.rhi = edx & 0xFFFF
	if sym == 0xFF {
		c.rlow = 0
	} else if (sym & 1) == 0 {
		c.rlow = uint32(uint16(edx - uint32(w[idx+1])))
	} else {
		c2 := uint32(sym) + 1
		var p uint32
		val := uint32(w[0])
		m := uint32(0x80)
		for i := 0; i < 8; i++ {
			if (c2 & m) != 0 {
				p += m
				val = uint32(uint16(val - uint32(w[p])))
			}
			m >>= 1
		}
		c.rlow = val & 0xFFFF
	}
	c.rtotal = uint32(total)
	return sym
}

func d3HalvePairs(p []uint16) {
	for i := 0; i+1 < len(p); i += 2 {
		d := uint32(p[i]) | (uint32(p[i+1]) << 16)
		d = ((d + 0x10001) & 0xFFFEFFFE) >> 1
		p[i] = uint16(d)
		p[i+1] = uint16(d >> 16)
	}
}

func (c *uha02Dec3) modelRebuild(ctx int) {
	base := ctx * 256
	tr := c.tree[base : base+256]
	fr := c.freq[base : base+256]
	d3HalvePairs(fr)
	var total uint16
	for i := 0; i < 256; i++ {
		total += fr[i]
	}
	tr[0] = total
	for i := 1; i < 256; i++ {
		tr[i] = fr[i-1]
	}
	for i := 1; i < 256; i++ {
		j := i + (i & -i)
		if j < 256 {
			tr[j] += tr[i]
		}
	}
}

func (c *uha02Dec3) modelHalve(ctx int, shift byte) {
	base := ctx * 256
	fr := c.freq[base : base+256]
	for n := byte(1); n < shift; n++ {
		d3HalvePairs(fr)
	}
	c.modelRebuild(ctx)
}

func (c *uha02Dec3) modelUpdate(sym byte) {
	inc := d3IncTab[c.order&3]
	base := int(c.prevCtx) * 256
	tr := c.tree[base : base+256]
	fr := c.freq[base : base+256]
	fr[sym] += inc
	if sym != 0xFF {
		i := (uint32(sym) + 1) & 0xFF
		bit := uint32(1)
		for i != 0 {
			if (i & bit) != 0 {
				tr[i] += inc
				i = (i + bit) & 0xFF
			}
			bit = (bit << 1) & 0xFF
			if bit == 0 {
				break
			}
		}
	}
	tr[0] += inc
	if tr[0] >= 0x4000 {
		c.modelRebuild(int(c.prevCtx))
	}

	switch c.mode {
	case 0, 5:
		c.prevCtx = sym
	case 1:
		c.prevCtx = (d3DE8[c.prevCtx&15] << 4) + d3DF8[sym]
	case 3:
		c.prevCtx = d3EF8[sym] + byte((c.counter%3)<<5)
	default:
		c.prevCtx = byte((c.counter&uint32(c.db))<<4) + d3DF8[sym]
	}
	c.counter++
}

func (c *uha02Dec3) hashByte() byte {
	return byte(c.hash >> uint(8*(c.db&3)))
}

func (c *uha02Dec3) putOrig(sym byte) {
	d := ^sym
	if c.mode != 0 {
		if !c.flag7 {
			d = -d
		}
		if (^sym) >= 0x80 {
			c.flag7 = !c.flag7
		}
		d += c.hashByte()
	}
	c.hash = (c.hash << 8) + uint32(d)
	c.lastOut = d
	c.outByte(d)
}

func (c *uha02Dec3) putTrans(b byte) {
	var d byte
	if c.mode != 0 {
		d = b - c.hashByte()
		if !c.flag7 {
			d = -d
		}
		if d >= 0x80 {
			c.flag7 = !c.flag7
		}
	} else {
		d = b
	}
	d = ^d
	c.hash = (c.hash << 8) + uint32(b)
	c.lastSym = d
	c.outByte(b)
}

func (c *uha02Dec3) updState(v uint32) {
	m := &c.state[c.stateIdx]
	if v == 2 {
		m[3] += 64
	}
	m[4] += 64
	if m[4] >= 0x4000 {
		h2 := (uint32(m[3]-m[2]) + 1) >> 1
		h3 := (uint32(m[4]-m[3]) + 1) >> 1
		m[3] = m[2] + uint16(h2)
		m[4] = m[3] + uint16(h3)
	}
	c.stateIdx = byte((v + 2*uint32(c.stateIdx) - 2) & 7)
}

func (c *uha02Dec3) updLenClass(v uint32) {
	m := &c.lenclass
	if v == 0 {
		m[1] += 64
	}
	if v <= 1 {
		m[2] += 64
	}
	m[3] += 64
	if m[3] >= 0x4000 {
		h0 := (uint32(m[1]-m[0]) + 1) >> 1
		h1 := (uint32(m[2]-m[1]) + 1) >> 1
		h2 := (uint32(m[3]-m[2]) + 1) >> 1
		m[1] = m[0] + uint16(h0)
		m[2] = m[1] + uint16(h1)
		m[3] = m[2] + uint16(h2)
	}
}

func d3RescaleCum(m []uint16, last int) {
	for d := last; d >= 1; d-- {
		diff := uint32(m[d] - m[d-1])
		m[d] = uint16((diff + 1) >> 1)
	}
	for a := 2; a <= last; a++ {
		m[a] += m[a-1]
	}
}

func (c *uha02Dec3) updDModel(v uint32) {
	for a := int(v) + 1; a < 44; a++ {
		c.dmodel[a] += 0x20
	}
	c.dmodel[44] += 0x20
	if c.dmodel[44] >= 0x4000 {
		d3RescaleCum(c.dmodel[:], 44)
	}
}

func (c *uha02Dec3) fillStep(idx int) {
	inc := uint16((uint32(c.dmodel[idx+1]) + 1) >> 1)
	for a := idx; a < 45; a++ {
		c.dmodel[a] += inc
	}
	d3RescaleCum(c.dmodel[:], 44)
}

func (c *uha02Dec3) updLenModel(v uint32) {
	var m []uint16
	last := 21
	if c.lenSel != 0 {
		m = c.lenB[:]
		last = 22
	} else {
		m = c.lenA[:]
	}
	for a := int(v) + 1; a < last; a++ {
		m[a] += 0x40
	}
	m[last] += 0x40
	if m[last] >= 0x4000 {
		d3RescaleCum(m, last)
	}
}

func (c *uha02Dec3) updDistList(v uint32) {
	cmax := int(c.classMax)
	if v < 3 {
		if v == 2 {
			c.smallm[2] += 0x20
		}
		c.smallm[3] += 0x20
		if c.smallm[3] >= 0x4000 {
			h2 := (uint32(c.smallm[2]-c.smallm[1]) + 1) >> 1
			h3 := (uint32(c.smallm[3]-c.smallm[2]) + 1) >> 1
			if h2 < 0x400 {
				h2 = 0x400
			}
			if h3 < 0x400 {
				h3 = 0x400
			}
			c.smallm[2] = c.smallm[1] + uint16(h2)
			c.smallm[3] = c.smallm[2] + uint16(h3)
		}
	} else {
		a := int(c.listMax) - 1 - int(v)
		for {
			a++
			if a >= cmax {
				break
			}
			c.d2[a] += 0x20
		}
		c.d2[cmax] += 0x20
		if c.d2[cmax] >= 0x4000 {
			for d := cmax; d >= 1; d-- {
				diff := uint32(c.d2[d] - c.d2[d-1])
				h := (diff + 1) >> 1
				if h < 0x100 {
					h = 0x100
				}
				c.d2[d] = uint16(h)
			}
			for x := 2; x <= cmax; x++ {
				c.d2[x] += c.d2[x-1]
			}
		}
	}
}

func (c *uha02Dec3) decLen() uint32 {
	var m []uint16
	start := 21
	if c.lenSel != 0 {
		m = c.lenB[:]
		start = 22
	} else {
		m = c.lenA[:]
	}
	c.rtotal = uint32(m[start])
	v := c.rget(c.rtotal)
	d := start
	for {
		d--
		if !(v < uint32(m[d]) && d > 0) {
			break
		}
	}
	c.rlow = uint32(m[d])
	c.rhi = uint32(m[d+1])
	c.rupd()

	var extra uint32
	if bits := uint32(d3LenBits[d]); bits != 0 {
		c.rtotal = bits
		extra = c.rget(bits)
		c.rlow = extra & 0xFF
		c.rhi = (extra + 1) & 0xFFFF
		c.rupd()
	}
	c.lenVal = d3LenBase[d] + byte(extra)
	return uint32(d)
}

func (c *uha02Dec3) decDist() uint32 {
	c.rtotal = uint32(c.dmodel[44])
	v := c.rget(c.rtotal)
	d := 44
	for {
		d--
		if !(v < uint32(c.dmodel[d]) && d > 0) {
			break
		}
	}
	c.rlow = uint32(c.dmodel[d])
	c.rhi = uint32(c.dmodel[d+1])
	c.rupd()
	c.matchPos = d3DistBase[d]

	switch d {
	case 40:
		c.lenSel = 0
		return uint32(d)
	case 41:
		ebx := int(c.classMax)
		c.rtotal = uint32(c.d2[ebx])
		v := c.rget(c.rtotal)
		for {
			high := c.d2[ebx-1]
			ebx--
			if v >= uint32(high) || ebx == 0 {
				break
			}
		}
		c.rlow = uint32(c.d2[ebx])
		c.rhi = uint32(c.d2[ebx+1])
		c.rupd()
		c.matchPos += c.classMax - 1 - uint32(ebx)
		c.lenSel = 1
		return uint32(d)
	case 42:
		ebx := 2
		c.rtotal = uint32(c.smallm[3])
		v := c.rget(c.rtotal)
		for {
			high := c.smallm[ebx]
			ebx--
			if v >= uint32(high) || ebx == 0 {
				break
			}
		}
		c.rlow = uint32(c.smallm[ebx+1])
		c.rhi = uint32(c.smallm[ebx+2])
		c.rupd()
		c.matchPos += uint32(1 - ebx)
		c.lenSel = 1
		return uint32(d)
	case 43:
		c.lenSel = 1
		return uint32(d)
	}

	ebx := d3DistSpan[d]
	if c.matchPos+ebx-1 > c.ringFill {
		ebx = c.ringFill - c.matchPos + 1
	}
	if ebx >= 2 {
		if ebx > 0x1000 {
			c.rtotal = ((ebx - 1) >> 12) + 1
			q := c.rget(c.rtotal) & 0xFFFF
			c.rlow = q
			c.rhi = q + 1
			c.rupd()
			c.matchPos += q << 12
			if c.rhi == c.rtotal {
				ebx -= q << 12
			} else {
				ebx = 0x1000
			}
		}
		if ebx >= 2 {
			c.rtotal = ebx
			low := c.rget(ebx) & 0xFFFF
			c.rlow = low
			c.rhi = low + 1
			c.rupd()
			c.matchPos += low
		}
	}
	c.lenSel = 0
	return uint32(d)
}

func (c *uha02Dec3) token() uint32 {
	m := &c.state[c.stateIdx]
	c.rtotal = uint32(m[4])
	v := c.rget(c.rtotal)
	d := 4
	for {
		d--
		if v >= uint32(m[d]) || d == 0 {
			break
		}
	}
	c.rlow = uint32(m[d])
	c.rhi = uint32(m[d+1])
	c.rupd()
	if d <= 1 {
		return uint32(d)
	}
	c.updState(uint32(d))
	return uint32(d)
}

func (c *uha02Dec3) resetModels() {
	for i := 0; i < 256; i++ {
		base := i * 256
		tr := c.tree[base : base+256]
		fr := c.freq[base : base+256]
		for j := 0; j < 256; j++ {
			fr[j] = 1
		}
		tr[0] = 256
		for j := 1; j < 256; j++ {
			tr[j] = 1
		}
		for j := 1; j < 256; j++ {
			k := j + (j & -j)
			if k < 256 {
				tr[k] += tr[j]
			}
		}
	}
}

func (c *uha02Dec3) control() {
	c.rtotal = 12
	v := c.rget(12)
	d := 12
	for {
		d--
		if !(v < uint32(d3CtlInit[d]) && d > 0) {
			break
		}
	}
	c.rlow = uint32(d3CtlInit[d])
	c.rhi = uint32(d3CtlInit[d+1])
	c.rupd()
	if d > 11 {
		c.err = errors.New("uha: v0.2 core3 invalid control token")
		return
	}
	v15, v14 := false, false
	switch {
	case d <= 5:
		v15 = true
	case d <= 9:
		v14 = true
	case d == 10:
		c.rawLit = !c.rawLit
	case d == 11:
		c.excLit = !c.excLit
	}
	if v15 {
		c.mode = byte(d)
		c.db = byte((d - 1) & 3)
		if c.outTotal != 0 {
			c.resetModels()
		}
	}
	if v14 {
		c.prevOrder = c.order
		c.order = byte(d - 6)
		if c.outTotal != 0 && !v15 {
			if shift := d3Excl[4*int(c.prevOrder)+int(c.order)]; shift != 0 {
				for i := 0; i < 256; i++ {
					c.modelHalve(i, shift)
				}
			}
		}
	}
}

func (c *uha02Dec3) literal() {
	var sym byte
	if c.rawLit {
		c.rtotal = 256
		s := c.rget(256) & 0xFF
		c.rlow = s
		c.rhi = (s + 1) & 0xFFFF
		c.rupd()
		sym = byte(s)
	} else if c.excLit {
		base := int(c.prevCtx) * 256
		sym = c.decTree2(c.tree[base : base+256])
		c.rupd()
	} else {
		base := int(c.prevCtx) * 256
		sym = c.decTree(c.tree[base : base+256])
		c.rupd()
	}
	c.modelUpdate(sym)
	c.putOrig(sym)
	c.dict[c.ringPos] = c.lastOut
	if c.ringFill < c.dictWrap {
		c.ringFill++
	}
	c.ringPos = (c.ringPos + 1) & c.dictMask
}

func (c *uha02Dec3) match() {
	for {
		idx := int(c.fillIdx)
		if c.ringFill >= d3FillThr[idx] {
			c.fillIdx--
			c.fillStep(idx)
		} else {
			break
		}
	}

	sym := c.decDist()
	c.updDModel(sym)

	var dist uint32
	var bl int
	if c.lenSel != 0 {
		if c.lenSel != 1 {
			c.err = errors.New("uha: v0.2 core3 invalid lenSel")
			return
		}
		distIdx := int(c.matchPos & 0xFF)
		if distIdx >= 16 {
			c.err = errors.New("uha: v0.2 core3 invalid distIdx")
			return
		}
		dist = c.distlist[distIdx]
		if distIdx != 0 {
			c.updDistList(uint32(distIdx))
		}
		bl = distIdx
	} else {
		dist = c.matchPos
		bl = int(c.listMax) - 1
	}
	if bl != 0 && dist > 1 {
		for k := bl; k > 0; k-- {
			c.distlist[k] = c.distlist[k-1]
		}
		c.distlist[0] = dist
	}

	src := (c.ringPos - dist) & c.dictMask
	lenSym := c.decLen()
	c.updLenModel(lenSym)
	cnt := int(c.lenVal)
	if cnt < 2 {
		c.err = errors.New("uha: v0.2 core3 invalid match length")
		return
	}
	for i := 0; i < cnt; i++ {
		b := c.dict[src]
		c.dict[c.ringPos] = b
		if c.ringFill < c.dictWrap {
			c.ringFill++
		}
		c.ringPos = (c.ringPos + 1) & c.dictMask
		src = (src + 1) & c.dictMask
		c.putTrans(b)
		c.modelUpdate(c.lastSym)
	}
}

func (c *uha02Dec3) run() {
	c.rtotal = uint32(c.lenclass[3])
	v := c.rget(c.rtotal)
	d := 3
	for {
		d--
		if !(v < uint32(c.lenclass[d]) && d > 0) {
			break
		}
	}
	c.rlow = uint32(c.lenclass[d])
	c.rhi = uint32(c.lenclass[d+1])
	c.rupd()
	c.updLenClass(uint32(d))

	rlen := uint32(0x100)
	if d == 2 {
		c.rtotal = 256
		bv := c.rget(256) & 0xFF
		c.rlow = bv
		c.rhi = bv + 1
		c.rupd()
		rlen += bv << 16
	}
	if d == 1 || d == 2 {
		c.rtotal = 256
		bv := c.rget(256) & 0xFF
		c.rlow = bv
		c.rhi = bv + 1
		c.rupd()
		rlen += bv << 8
	}
	c.rtotal = 256
	bv := c.rget(256) & 0xFF
	c.rlow = bv
	c.rhi = bv + 1
	c.rupd()
	rlen += bv

	c.rtotal = 256
	bv = c.rget(256) & 0xFF
	c.rlow = bv
	c.rhi = bv + 1
	c.rupd()
	b := byte(bv)

	for i := 0; i < 255; i++ {
		c.dict[c.ringPos] = b
		if c.ringFill < c.dictWrap {
			c.ringFill++
		}
		c.ringPos = (c.ringPos + 1) & c.dictMask
	}
	for i := 0; i < 5; i++ {
		c.putTrans(b)
		c.modelUpdate(c.lastSym)
	}
	rlen -= 5
	c.fillOut(b, rlen)
	for i := uint32(0); i < rlen; i++ {
		c.modelUpdate(c.lastSym)
	}
}

func uha02Dec3Decode(in []byte, method byte, outLen uint32, out []byte) error {
	if outLen == 0 {
		return nil
	}
	if method < 8 || method > 43 {
		return fmt.Errorf("uha: invalid v0.2 core3 method %d", method)
	}
	group := 3
	if method < 20 {
		group = 1
	} else if method < 32 {
		group = 2
	}
	dictSize := uint32(1) << (uint((method-8)%12) + 10)

	c := &uha02Dec3{
		in:       in,
		out:      out,
		outExp:   outLen,
		tree:     make([]uint16, 256*256),
		freq:     make([]uint16, 256*256),
		dict:     make([]byte, dictSize+256),
		dictSize: dictSize,
		dictWrap: dictSize - 255,
		dictMask: dictSize - 1,
		listMax:  d3DB[group],
		classMax: d3DB[group] - 3,
		stateIdx: 7,
		prevCtx:  0xFF,
		order:    3,
		prevOrder: 3,
		flag7:    true,
		fillIdx:  byte(len(d3FillThr) - 1),
		hash:     0xFFFFFFFF,
		matchPos: 0xFFFFFFFF,
		ringFill: 31,
		rangeV:   0x10000,
	}
	c.resetModels()
	for i := 0; i < 8; i++ {
		c.state[i] = d3StateInit
	}
	c.lenA = d3LenInit
	c.lenB = d3LenInit
	c.dmodel = d3DModelInit
	c.smallm = d3SmallInit
	c.d2 = d3D2Init
	c.lenclass = d3LenClassInit
	for i := range c.distlist {
		c.distlist[i] = 0xFFFFFFFF
	}

	for i := 0; i < 16; i++ {
		c.code = (c.code << 1) | c.bit()
	}
	if c.err != nil {
		return c.err
	}

	for c.outTotal < c.outExp && c.err == nil {
		switch c.token() {
		case 0:
			c.control()
		case 1:
			c.run()
		case 2:
			c.match()
		case 3:
			c.literal()
		default:
			c.err = errors.New("uha: v0.2 core3 invalid token")
		}
	}
	if c.err != nil {
		return c.err
	}
	if c.outTotal < c.outExp {
		return errors.New("uha: v0.2 core3 truncated output")
	}
	return nil
}

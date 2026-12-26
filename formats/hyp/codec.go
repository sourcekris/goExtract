package hyp

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

// hyperChecksum computes Hyper 2.6's 32-bit rolling add-and-rotate-left checksum
// over the stored/compressed payload bytes (HYPER.EXE @ 0x288C..0x289B).
func hyperChecksum(cdata []byte) uint32 {
	var sum uint32
	for _, b := range cdata {
		sum += uint32(b)
		sum = bits.RotateLeft32(sum, 1)
	}
	return sum
}

type hypBitReader struct {
	src []byte
	pos int
	cur byte
	rem int
}

func newHypBitReader(src []byte) *hypBitReader {
	r := &hypBitReader{src: src}
	if len(src) > 0 {
		r.cur = src[0]
		r.pos = 0
		r.rem = 8
	}
	return r
}

// readBit matches UNHYP @ 0x4429 (LSB-first single bit).
func (r *hypBitReader) readBit() uint16 {
	bit := uint16(r.cur & 1)
	r.cur >>= 1
	r.rem--
	if r.rem == 0 {
		r.pos++
		r.rem = 8
		if r.pos < len(r.src) {
			r.cur = r.src[r.pos]
		} else {
			r.cur = 0
		}
	}
	return bit
}

// readVarInt matches UNHYP @ 0x43E1 (truncated binary code for 0..maxVal).
func (r *hypBitReader) readVarInt(maxVal uint16) uint16 {
	cx := uint16(1)
	ax := uint16(1)
	for {
		if r.readBit() == 0 {
			ax ^= cx
		}
		cx <<= 1
		ax |= cx
		if ax > maxVal {
			ax ^= cx
			return ax
		}
	}
}

// readFixedMask matches UNHYP @ 0x4468 (used by MC/QC methods).
func (r *hypBitReader) readFixedMask(maxMask uint16) uint16 {
	dx := maxMask
	var ax uint16
	cl := uint(16)
	for {
		bit := r.readBit()
		ax = (ax >> 1) | (bit << 15)
		cl--
		dx >>= 1
		if dx == 0 {
			break
		}
	}
	return ax >> cl
}

func getW(mem []byte, addr uint16) uint16 {
	if addr == 0xFFFF {
		return uint16(mem[0xFFFF]) | (uint16(mem[0]) << 8)
	}
	return binary.LittleEndian.Uint16(mem[addr : addr+2])
}

func setW(mem []byte, addr uint16, v uint16) {
	if addr == 0xFFFF {
		mem[0xFFFF] = byte(v)
		mem[0] = byte(v >> 8)
		return
	}
	binary.LittleEndian.PutUint16(mem[addr:addr+2], v)
}

type hypDecoder struct {
	br     *hypBitReader
	method int
	ds     []byte // 64 KiB segment 1 (UNHYP DS)
	es     []byte // 64 KiB segment 2 (UNHYP ES)

	// Block & dictionary state
	numSyms  uint16 // cs:[0x4332]
	dictBase uint16 // cs:[0x4334]
	lastSym  uint16 // cs:[0x490B]
	treeFree uint16 // cs:[0x4729]
	mcFree   uint16 // cs:[0x44B0]

	// Method-dependent HP/NM parameters (cs:[0x4686..0x4694])
	p4686 uint16
	p4688 uint16
	p468A uint16
	p468C uint16
	p468E uint16
	p4690 uint16
	p4692 uint16
	p4694 uint16
}

// decodeHyper decompresses a Hyper archive payload for methods:
// 0 ("MC"), 1 ("QC"), 3 ("NM"), and 4 ("HP").
func decodeHyper(method int, cdata []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	if len(cdata) == 0 {
		return nil, fmt.Errorf("hyp: empty compressed payload for %d-byte file", origSize)
	}

	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, fmt.Errorf("hyp: %w", err)
	}

	d := &hypDecoder{
		br:       newHypBitReader(cdata),
		method:   method,
		ds:       make([]byte, 65536),
		es:       make([]byte, 65536),
		dictBase: 0x01FE,
		numSyms:  0x00FF,
	}

	out := make([]byte, 0, initCap)
	maxBlocks := int(origSize)/2 + 64
	if maxBlocks < 256 {
		maxBlocks = 256
	}

	for blk := 0; blk < maxBlocks; blk++ {
		switch method {
		case 0: // MC
			d.decodeMCBlock()
		case 1: // QC
			d.decodeQCBlock()
		case 3, 4: // NM, HP
			d.compactDict()
			d.decodeHPBlock()
		default:
			return nil, fmt.Errorf("hyp: unsupported method %d", method)
		}

		if err := d.expandBlock(&out, origSize); err != nil {
			return nil, err
		}
		if d.numSyms == 0x00FF {
			break
		}
	}

	if uint32(len(out)) != origSize {
		return nil, fmt.Errorf("hyp: decoded size %d != expected %d", len(out), origSize)
	}
	return out, nil
}

// initParams matches UNHYP @ 0x4696.
func (d *hypDecoder) initParams() {
	if d.method == 3 {
		d.p4686 = uint16(0xFFF8) // -8
		d.p4688 = 8
		d.p468A = 0x96
		d.p4694 = 0x7C1
	} else {
		bx := int16(d.numSyms - 0xFF)
		d.p4686 = uint16(0xFFFC) // -4
		d.p4688 = 8
		ax := int16((int32(0x9C) * int32(bx)) / 0x1F00)
		d.p468A = uint16(ax&^1) + 4
		d.p4694 = 0x546
	}
	d.p468C = d.p468A + 0x1FE
	d.p468E = 4 + d.p4688 - d.p4686
	d.p4690 = d.p468E + d.p468A + 2
	d.p4692 = d.p4690 + 6
}

// addTreeNode matches UNHYP @ 0x472B.
func (d *hypDecoder) addTreeNode() {
	di := d.treeFree
	bx := di - 2
	setW(d.ds, di+0x6004, bx)
	setW(d.ds, di+0x6006, bx)
	setW(d.ds, di-0x3BF6, 2)

	leaf := getW(d.es, 0xC326)
	setW(d.ds, di-0x6DF8, leaf+1)

	prevChild := getW(d.ds, di-0x6DFC)
	setW(d.ds, di-0x6DFC, di)
	setW(d.ds, di-0x6DFA, prevChild)
	setW(d.es, prevChild-0x7E71, di)

	w := getW(d.ds, di-0x3BFA)
	setW(d.ds, di-0x3BF8, w)
	di += 2

	leaf = getW(d.es, 0xC326)
	setW(d.es, leaf-0x7E70, di)
	setW(d.es, 0xC326, leaf+2)

	di += 2
	d.treeFree = di
	di -= 6
	d.updateTreeAt(di, false)
}

// updateTreeAt matches UNHYP @ 0x4786 (fromLeaf=true) and 0x47D3 (fromLeaf=false).
func (d *hypDecoder) updateTreeAt(di uint16, fromLeaf bool) {
	first := fromLeaf
	for {
		w := getW(d.ds, di-0x3BF8)
		if w >= 0x2000 {
			return
		}
		si := getW(d.es, w-0x3CDA)
		setW(d.es, w-0x3CDA, si+2)
		if di != si {
			bx := getW(d.ds, di-0x6DFA)
			if first {
				setW(d.es, bx-0x7E71, si)
			} else {
				setW(d.ds, bx+0x6006, si)
				setW(d.ds, bx+0x6004, si)
			}
			oldSI := getW(d.ds, si-0x6DFA)
			setW(d.ds, si-0x6DFA, bx)
			bx = oldSI
			if (bx & 1) == 0 {
				setW(d.ds, bx+0x6006, di)
				setW(d.ds, bx+0x6004, di)
			} else {
				setW(d.es, bx-0x7E71, di)
			}
			setW(d.ds, di-0x6DFA, bx)
		}
		setW(d.ds, si-0x3BF8, getW(d.ds, si-0x3BF8)+2)
		di = getW(d.ds, si+0x6004)
		if si == 0 {
			return
		}
		first = false
	}
}

// initHPModel matches UNHYP @ 0x47FB.
func (d *hypDecoder) initHPModel() {
	// Zero es[0xC328..0xE327] (0x1000 words)
	for i := uint16(0); i < 0x1000; i++ {
		setW(d.es, 0xC328+i*2, 0)
	}
	si := uint16(0)
	di := d.p4692
	for cx := 0; cx < 0x1FFF; cx++ {
		setW(d.es, si, di)
		setW(d.es, di+0x4000, si)
		setW(d.es, di-0x7E70, 0)
		di += 2
		si += 2
	}
	for i := uint16(0); i < 4; i++ {
		setW(d.es, 0xC320+i*2, d.p4692)
	}
	setW(d.ds, 0x9206, 1)
	setW(d.ds, 0xC408, 2)
	setW(d.ds, 0x6004, 0)
	setW(d.es, 0xC326, 2)
	setW(d.es, 0x8190, 0)
	d.treeFree = 2

	cnt := int(d.p4692>>1) - 1
	for i := 0; i < cnt; i++ {
		d.addTreeNode()
	}
}

// decodeTreeSym matches UNHYP @ 0x48A3.
func (d *hypDecoder) decodeTreeSym() uint16 {
	si := uint16(0)
	for {
		si = getW(d.ds, si-0x6DFA)
		if (si & 1) != 0 {
			break
		}
		si += d.br.readBit() << 1
	}
	si--
	di := getW(d.es, si-0x7E70)
	d.updateTreeAt(di, true)
	return si
}

// promoteBucket matches UNHYP @ 0x48C3.
func (d *hypDecoder) promoteBucket(si uint16) {
	bx := getW(d.es, si-0x7E70)
	di := getW(d.es, bx-0x3CDE)
	sym := getW(d.es, si+0x4000)
	setW(d.es, sym, di)
	oldSym := getW(d.es, di+0x4000)
	setW(d.es, di+0x4000, sym)
	setW(d.es, oldSym, si)
	setW(d.es, si+0x4000, oldSym)

	bkt := getW(d.es, di-0x7E70)
	if bkt == 4 {
		d.addTreeNode()
		d.updateTreeAt(d.treeFree-2, true)
		return
	}
	bkt += 2
	setW(d.es, di-0x7E70, bkt)
	setW(d.es, bkt-0x3CE0, di+2)
}

// decodeHPBlock matches UNHYP @ 0x4A58..0x4B6A.
func (d *hypDecoder) decodeHPBlock() {
	d.numSyms = d.br.readVarInt(0x1FFF)
	d.initParams()
	d.initHPModel()
	limit := d.numSyms << 1
	di := d.dictBase - 2
	d.lastSym = 0x200
	setW(d.es, 0xC320, d.p4692+0x1FE)

	for {
		di += 2
		if di >= limit {
			break
		}
		if di > d.p468C {
			setW(d.es, 0xC320, di+d.p4692-d.p468A)
		}

		bx := d.decodeTreeSym()
		if bx == 0 {
			ax := d.lastSym + 4
			setW(d.ds, di, ax)
			di += 2
			for {
				ax += 4
				setW(d.ds, di, ax)
				di += 2
				if d.br.readBit() == 0 {
					break
				}
			}
			di -= 2
			d.lastSym = ax
			continue
		}
		if bx < d.p468E {
			val := bx - 2 + d.p4686 + d.lastSym
			setW(d.ds, di, val)
			d.lastSym = val
			continue
		}
		if bx < d.p4690 {
			val := di - (bx - d.p468E)
			setW(d.ds, di, val)
			d.lastSym = val
			continue
		}

		var ax uint16
		if bx >= d.p4692 {
			ax = getW(d.es, bx+0x4000)
		} else {
			sub := bx - d.p4690
			si := getW(d.es, sub-0x3CDE)
			span := (getW(d.es, sub-0x3CE0) - si) >> 1
			si += d.br.readVarInt(span) << 1
			ax = getW(d.es, si+0x4000)
			d.promoteBucket(si)
		}

		if ax < 0x200 {
			setW(d.ds, di, ax>>1)
		} else {
			setW(d.ds, di, ax)
			d.lastSym = ax
		}
	}
}

// compactDict matches UNHYP @ 0x4EF8..0x4F92.
func (d *hypDecoder) compactDict() {
	d.dictBase = 0x01FE
	if d.numSyms != 0x1FFF {
		return
	}
	for i := uint16(0); i < 0x1FFF; i++ {
		setW(d.ds, 0xA002+i*2, 0)
	}
	var count uint16
	var mark func(di uint16)
	mark = func(di uint16) {
		if getW(d.ds, di-0x5FFE) != 0 {
			return
		}
		si := getW(d.ds, di)
		if si >= 0x200 {
			mark(si - 2)
			if di != si {
				mark(si)
			}
		}
		setW(d.ds, di-0x5FFE, 1)
		count++
	}
	di := uint16(0x3FFE)
	for {
		di -= 2
		mark(di)
		if count >= d.p4694 || di <= 0x01FE {
			break
		}
	}
	d.dictBase = (count + 0xFF) << 1
	bx := uint16(0x01FE)
	di = 0x01FC
	for bx < d.dictBase {
		di += 2
		if getW(d.ds, di-0x5FFE) == 0 {
			continue
		}
		setW(d.ds, di-0x5FFE, bx)
		si := getW(d.ds, di)
		if si >= 0x200 {
			si = getW(d.ds, si-0x5FFE)
		}
		setW(d.ds, bx, si)
		bx += 2
	}
}

// expandBlock matches UNHYP @ 0x4D87..0x4DFA (expands grammar pairs into bytes).
func (d *hypDecoder) expandBlock(out *[]byte, origSize uint32) error {
	start := d.dictBase
	end := d.numSyms << 1
	if end < start {
		return fmt.Errorf("hyp: invalid block bounds (%d < %d)", end, start)
	}
	var stack []uint16
	for si := start; si < end; si += 2 {
		ax := getW(d.ds, si)
		for {
			if (ax >> 8) == 0 {
				if uint32(len(*out)) >= origSize {
					return fmt.Errorf("hyp: output overflow (> %d bytes)", origSize)
				}
				*out = append(*out, byte(ax))
				if len(stack) == 0 {
					break
				}
				ax = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
			} else {
				bx := ax
				right := getW(d.ds, bx)
				if right == bx {
					right = getW(d.ds, bx-2)
				}
				if len(stack) > 65536 {
					return fmt.Errorf("hyp: grammar expansion cycle detected")
				}
				stack = append(stack, right)
				ax = getW(d.ds, bx-2)
			}
		}
	}
	return nil
}

// decodeMCBlock matches UNHYP @ 0x4531..0x45D3 (legacy "MC" method 0).
func (d *hypDecoder) decodeMCBlock() {
	for i := uint16(0); i < 0x1000; i++ {
		setW(d.es, 0x2000+i*2, 0x4000)
	}
	// Note: in 0x453D..0x45D2 DS and ES are swapped temporarily; we address d.es as tree seg, d.ds as dict seg.
	ax := uint16(0x4000)
	si := uint16(0)
	di := uint16(0x4000)
	for {
		setW(d.es, si, di)
		setW(d.es, di+2, si)
		setW(d.es, di, ax)
		setW(d.es, di+4, 2)
		if si == 0x1FFE {
			break
		}
		ax = di
		di += 6
		setW(d.es, di, ax)
		setW(d.es, di+4, 2)
		di += 6
		si += 2
	}
	d.mcFree = 0x4006

	mcUpdate := func(node uint16) {
		for {
			w := getW(d.es, node+4)
			if w >= 0x2000 {
				return
			}
			t := getW(d.es, w+0x1FFE)
			setW(d.es, w+0x1FFE, t+6)
			if node != t {
				b1 := getW(d.es, node+2)
				if b1 > 0x1FFE {
					setW(d.es, b1+6, t)
				}
				setW(d.es, b1, t)
				b2 := getW(d.es, t+2)
				setW(d.es, t+2, b1)
				if b2 > 0x1FFE {
					setW(d.es, b2+6, node)
				}
				setW(d.es, b2, node)
				setW(d.es, node+2, b2)
			}
			setW(d.es, t+4, getW(d.es, t+4)+2)
			node = getW(d.es, t)
			if t == 0x4000 {
				return
			}
		}
	}
	mcAdd := func() {
		n := d.mcFree
		b := getW(d.es, n-4)
		setW(d.es, n-4, n)
		setW(d.es, b, n)
		setW(d.es, n+2, b)
		d.mcFree = n + 12
		mcUpdate(n - 6)
	}
	mcDecode := func() uint16 {
		n := uint16(0x4000)
		for {
			n = getW(d.es, n+2)
			if n <= 0x2000 {
				break
			}
			if (d.br.readFixedMask(1) & 1) != 0 {
				n += 6
			}
		}
		sym := n >> 1
		mcUpdate(getW(d.es, n))
		return sym
	}

	for i := 0; i < 0xFF; i++ {
		mcAdd()
	}
	d.numSyms = d.br.readFixedMask(0x1FFF)
	if d.numSyms <= 0xFF {
		return
	}
	cnt := int(d.numSyms - 0xFF)
	si = 0x01FE
	for i := 0; i < cnt; i++ {
		var val uint16
		if si < 0x1FFE {
			val = mcDecode()
			mcAdd()
		} else if (d.br.readFixedMask(1) & 1) != 0 {
			val = mcDecode()
		} else {
			val = d.br.readFixedMask((si-0x1FFE)>>1) + 0x1000
		}
		if (val >> 8) != 0 {
			val <<= 1
		}
		setW(d.ds, si, val)
		si += 2
	}
}

// decodeQCBlock matches UNHYP @ 0x45D4..0x4685 (legacy "QC" method 1).
func (d *hypDecoder) decodeQCBlock() {
	si := uint16(0)
	di := uint16(0x4000)
	for i := 0; i < 0x2000; i++ {
		setW(d.es, si, di)
		setW(d.es, di, si)
		setW(d.es, di+2, 0)
		si += 2
		di += 4
	}
	for i := uint16(0); i < 5; i++ {
		setW(d.es, 0xC000+i*2, 0x4000)
	}
	setW(d.es, 0xC000, 0x4400)

	d.numSyms = d.br.readFixedMask(0x1FFF)
	limit := d.numSyms << 1
	for outOff := uint16(0x01FE); outOff < limit; outOff += 2 {
		bkt := d.br.readFixedMask(3) << 1
		base := getW(d.es, bkt+0xC002)
		span := (getW(d.es, bkt+0xC000) - base) >> 2
		idx := base + (d.br.readFixedMask(span) << 2)
		val := getW(d.es, idx) >> 1
		lvl := getW(d.es, idx+2)
		if lvl != 3 {
			lb := lvl << 1
			dst := getW(d.es, lb+0xC002)
			setW(d.es, lb+0xC002, dst+4)
			s1 := getW(d.es, idx)
			setW(d.es, s1, dst)
			s2 := getW(d.es, dst)
			setW(d.es, dst, s1)
			setW(d.es, s2, idx)
			setW(d.es, idx, s2)
			setW(d.es, dst+2, getW(d.es, dst+2)+1)
		}
		setW(d.es, 0xC000, getW(d.es, 0xC000)+4)
		if (val >> 8) != 0 {
			val <<= 1
		}
		setW(d.ds, outOff, val)
	}
}

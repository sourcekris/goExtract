package kgb

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// chState holds the shared rotating input history buffer and byte position tables.
type chState struct {
	mask     uint32
	buf      pagedBytes
	p        uint32
	bp       uint32
	hiNibble uint32
	loNibble uint32
	lpos     [256][4]uint32
}

func newChState(mem int) *chState {
	n := uint32(1) << uint(19+mem-b2i(mem >= 6))
	c := &chState{
		mask:     n - 1,
		buf:      newPagedBytes(n),
		loNibble: 1,
	}
	c.buf.set(0, 1)
	return c
}

func (c *chState) at(i int) uint32    { return uint32(c.buf.get((c.p - uint32(i)) & c.mask)) }
func (c *chState) cur() uint32        { return uint32(c.buf.get(c.p & c.mask)) }
func (c *chState) idx(i uint32) uint32 { return uint32(c.buf.get(i & c.mask)) }
func (c *chState) pos() uint32        { return c.p }
func (c *chState) posChar(ch uint8, i int) uint32 {
	return c.lpos[ch][i&3]
}
func (c *chState) bpos() uint32 { return c.bp }
func (c *chState) hi() uint32   { return c.hiNibble }
func (c *chState) lo() uint32   { return c.loNibble }

func (c *chState) update(y int) {
	pos := c.p & c.mask
	r := c.buf.get(pos)
	r += r + byte(y)
	c.buf.set(pos, r)
	c.bp++
	if c.bp == 8 {
		c.lpos[r][3] = c.lpos[r][2]
		c.lpos[r][2] = c.lpos[r][1]
		c.lpos[r][1] = c.lpos[r][0]
		c.lpos[r][0] = c.p
		c.bp = 0
		c.p++
		c.buf.set(c.p&c.mask, 1)
	}
	c.loNibble += c.loNibble + uint32(y)
	if c.loNibble >= 16 {
		c.hiNibble = c.loNibble - 16
		c.loNibble = 1
	}
}

// mixer combines model bit-count predictions with adaptive gradient-descent weights.
type mixer struct {
	bc0 [64]uint32
	bc1 [64]uint32
	wt  [16][64]uint32
	n   int
	c   int
}

func newMixer() mixer {
	var m mixer
	for i := 0; i < 16; i++ {
		for j := 0; j < 64; j++ {
			m.wt[i][j] = 1
		}
	}
	return m
}

func (m *mixer) write(n0, n1 int) {
	m.bc0[m.n] = uint32(n0)
	m.bc1[m.n] = uint32(n1)
	m.n++
}

func (m *mixer) add(n0, n1 int) {
	m.bc0[m.n-1] += uint32(n0)
	m.bc1[m.n-1] += uint32(n1)
}

func (m *mixer) predict(c int) int {
	m.c = c
	n0 := int32(1)
	n1 := int32(1)
	for j := 0; j < m.n; j++ {
		w := m.wt[c][j]
		n0 += int32(m.bc0[j] * w)
		n1 += int32(m.bc1[j] * w)
	}
	sum := n0 + n1
	for sum > 2000000000/pscale {
		sum /= 4
		n1 /= 4
	}
	return int((pscale - 1) * n1 / sum)
}

func (m *mixer) update(y int, r *rng) {
	var s0, s1 uint32
	for i := 0; i < m.n; i++ {
		w := m.wt[m.c][i] + 48
		s0 += w * m.bc0[i]
		s1 += w * m.bc1[i]
	}
	if s0 > 0 && s1 > 0 {
		s := s0 + s1
		sy := s0
		if y != 0 {
			sy = s1
		}
		sy1 := (0xffffffff/sy + (r.next() & 1023)) >> 10
		s1v := (0xffffffff/s + (r.next() & 1023)) >> 10
		for i := 0; i < m.n; i++ {
			bcy := m.bc0[i]
			if y != 0 {
				bcy = m.bc1[i]
			}
			dw := int32(bcy*sy1-(m.bc0[i]+m.bc1[i])*s1v+(r.next()&255)) >> 8
			w := int32(m.wt[m.c][i]) + dw
			if w < 1 {
				w = 1
			} else if w > 65535 {
				w = 65535
			}
			m.wt[m.c][i] = uint32(w)
		}
	}
	m.n = 0
}

// multiMixer averages 1 mixer (MEM < 5) or 2 mixers (MEM >= 5).
type multiMixer struct {
	mem int
	m1  mixer
	m2  mixer
}

func newMultiMixer(mem int) *multiMixer {
	return &multiMixer{
		mem: mem,
		m1:  newMixer(),
		m2:  newMixer(),
	}
}

func (mm *multiMixer) write(n0, n1 int) {
	mm.m1.write(n0, n1)
	if mm.mem >= 5 {
		mm.m2.write(n0, n1)
	}
}

func (mm *multiMixer) add(n0, n1 int) {
	mm.m1.add(n0, n1)
	if mm.mem >= 5 {
		mm.m2.add(n0, n1)
	}
}

func (mm *multiMixer) predict(ch *chState) int {
	ctx1 := int(ch.at(1)>>5) + 8*b2i(ch.posChar(0, 3) < ch.posChar(32, 3))
	p1 := uint32(mm.m1.predict(ctx1))
	if mm.mem >= 5 {
		ctx2 := int(ch.at(1)>>6) + 4*int(ch.at(2)>>6)
		p2 := uint32(mm.m2.predict(ctx2))
		return int((p1 + p2) / 2)
	}
	return int(p1)
}

func (mm *multiMixer) update(y int, r *rng) {
	mm.m1.update(y, r)
	if mm.mem >= 5 {
		mm.m2.update(y, r)
	}
}

// counterMap1 is the run-length byte predictor used for MEM >= 5.
type counterMap1 struct {
	nBits uint32
	t     pagedCM1
	cxt   uint32
}

func newCounterMap1(n int) counterMap1 {
	if n <= 1 {
		return counterMap1{nBits: 1}
	}
	nb := uint32(n - 1)
	return counterMap1{
		nBits: nb,
		t:     newPagedCM1(uint32(1) << nb),
	}
}

func (cm *counterMap1) update(h uint32, ch *chState) {
	if ch.bpos() == 0 {
		e := cm.t.getPtr(cm.cxt)
		c1 := uint8(ch.at(1))
		if e.n == 0 {
			e.n = 1
			e.c = c1
		} else if e.c == c1 {
			if e.n < 255 {
				e.n++
			}
		} else {
			e.c = c1
			e.n = 1
		}
	}
	cm.cxt = h >> (32 - cm.nBits)
}

func (cm *counterMap1) add(ch *chState, mm *multiMixer) {
	e := cm.t.get(cm.cxt)
	if ((uint32(e.c) + 256) >> (8 - ch.bpos())) == ch.cur() {
		if (e.c>>(7-ch.bpos()))&1 != 0 {
			mm.add(0, int(e.n))
		} else {
			mm.add(int(e.n), 0)
		}
	}
}

// counterMap2 is the nibble-oriented counter-state hash map.
type counterMap2 struct {
	cxt uint32
	ht2 hashTablePAQ
	cp  [8]*counter
}

func newCounterMap2(n int) counterMap2 {
	return counterMap2{ht2: newHashTablePAQ(n)}
}

func (cm *counterMap2) add(ch *chState, h *paqHash, mm *multiMixer) {
	bcount := ch.bpos()
	if bcount == 4 {
		cm.cxt ^= h.h2(uint8(ch.hi()), uint8(cm.cxt))
		cm.ht2.set(cm.cxt)
	}
	c := cm.ht2.get(ch.lo())
	cm.cp[bcount] = c
	mm.add(c.get0(), c.get1())
}

func (cm *counterMap2) write(ch *chState, h *paqHash, mm *multiMixer) {
	mm.write(0, 0)
	cm.add(ch, h, mm)
}

func (cm *counterMap2) update(hashVal uint32, ch *chState, r *rng) {
	c := ch.at(1)
	for i := 0; i < 8; i++ {
		if cm.cp[i] != nil {
			cm.cp[i].add(int((c>>(7-uint(i)))&1), r)
			cm.cp[i] = nil
		}
	}
	cm.cxt = hashVal
	cm.ht2.set(cm.cxt)
}

// counterMap combines counterMap2 with counterMap1 when MEM >= 5.
type counterMap struct {
	useCM1 bool
	cm1    counterMap1
	cm2    counterMap2
}

func newCounterMap(n int, mem int) counterMap {
	if n <= 0 {
		return counterMap{}
	}
	use1 := mem >= 5
	var c1 counterMap1
	if use1 {
		c1 = newCounterMap1(n - 2)
	}
	return counterMap{
		useCM1: use1,
		cm1:    c1,
		cm2:    newCounterMap2(n),
	}
}

func (cm *counterMap) update(h uint32, ch *chState, r *rng) {
	if cm.useCM1 {
		cm.cm1.update(h, ch)
	}
	cm.cm2.update(h, ch, r)
}

func (cm *counterMap) write(ch *chState, h *paqHash, mm *multiMixer) {
	cm.cm2.write(ch, h, mm)
	if cm.useCM1 {
		cm.cm1.add(ch, mm)
	}
}

func (cm *counterMap) add(ch *chState, h *paqHash, mm *multiMixer) {
	cm.cm2.add(ch, h, mm)
	if cm.useCM1 {
		cm.cm1.add(ch, mm)
	}
}

// charModel implements order 0..9 character n-gram context models.
type charModel struct {
	mem int
	t0  [256]counter
	t1  [65536]counter
	t2  counterMap
	t3  counterMap
	t4  counterMap
	t5  counterMap
	t6  counterMap
	t7  counterMap
	t8  counterMap
	t9  counterMap
	cxt [10]uint32
	cp0 *counter
	cp1 *counter
}

func newCharModel(mem int) *charModel {
	cm := &charModel{
		mem: mem,
		t2:  newCounterMap(mem+15, mem),
		t3:  newCounterMap(mem+17, mem),
		t4:  newCounterMap(mem+18, mem),
	}
	if mem >= 1 {
		cm.t5 = newCounterMap(mem+18, mem)
	}
	if mem >= 3 {
		cm.t6 = newCounterMap(mem+18, mem)
		cm.t7 = newCounterMap(mem+18, mem)
	}
	if mem >= 5 {
		sz := mem + 18 - b2i(mem >= 6)
		cm.t8 = newCounterMap(sz, mem)
		cm.t9 = newCounterMap(sz, mem)
	}
	cm.cp0 = &cm.t0[0]
	cm.cp1 = &cm.t1[0]
	return cm
}

func (cm *charModel) model(ch *chState, h *paqHash, mm *multiMixer, r *rng) {
	y := int(ch.at(b2i(ch.bpos() == 0)) & 1)
	cm.cp0.add(y, r)
	cm.cp1.add(y, r)

	if ch.bpos() == 0 {
		c1 := uint8(ch.at(1))
		for i := 9; i > 0; i-- {
			cm.cxt[i] = cm.cxt[i-1] ^ h.h2(c1, uint8(i))
		}
		cm.t2.update(cm.cxt[2], ch, r)
		cm.t3.update(cm.cxt[3], ch, r)
		cm.t4.update(cm.cxt[4], ch, r)
		if cm.mem >= 1 {
			cm.t5.update(cm.cxt[5], ch, r)
		}
		if cm.mem >= 3 {
			cm.t6.update(cm.cxt[6], ch, r)
			cm.t7.update(cm.cxt[7], ch, r)
		}
		if cm.mem >= 5 {
			cm.t8.update(cm.cxt[8], ch, r)
			cm.t9.update(cm.cxt[9], ch, r)
		}
	}

	cm.cp0 = &cm.t0[ch.cur()]
	cm.cp1 = &cm.t1[ch.cur()+256*ch.at(1)]

	mm.write(cm.cp0.get0(), cm.cp0.get1())
	mm.write(cm.cp1.get0(), cm.cp1.get1())
	cm.t2.write(ch, h, mm)
	cm.t3.write(ch, h, mm)
	cm.t4.write(ch, h, mm)
	if cm.mem >= 1 {
		cm.t5.add(ch, h, mm)
	}
	if cm.mem >= 3 {
		cm.t6.write(ch, h, mm)
		cm.t7.add(ch, h, mm)
	}
	if cm.mem >= 5 {
		cm.t8.write(ch, h, mm)
		cm.t9.add(ch, h, mm)
	}
}

// matchModel predicts from up to 4 long context matches (>= 8 bytes).
type matchModel struct {
	nBits uint32
	hash  [2]uint32
	begin [4]uint32
	end   [4]uint32
	ptr   pagedUint32
}

func newMatchModel(mem int) *matchModel {
	if mem < 2 {
		return nil
	}
	nb := uint32(17 + mem - b2i(mem >= 6))
	return &matchModel{
		nBits: nb,
		ptr:   newPagedUint32(uint32(1) << nb),
	}
}

func (m *matchModel) model(ch *chState, mm *multiMixer) {
	if ch.bpos() == 0 {
		c1 := ch.at(1)
		m.hash[0] = m.hash[0]*(16*56797157) + c1 + 1
		m.hash[1] = m.hash[1]*(2*45684217) + c1 + 1
		h := m.hash[0] >> (32 - m.nBits)
		if (m.hash[0] >> 28) == 0 {
			h = m.hash[1] >> (32 - m.nBits)
		}
		for i := 0; i < 4; i++ {
			if m.end[i] != 0 && c1 == ch.idx(m.end[i]) {
				m.end[i]++
			}
		}
		ptrH := m.ptr.get(h)
		for i := 0; i < 4; i++ {
			if m.end[i] == 0 {
				dup := false
				for j := 0; j < 4; j++ {
					if ptrH == m.end[j] {
						dup = true
						break
					}
				}
				if dup {
					break
				}
				m.end[i] = ptrH
				if m.end[i] > 0 {
					m.begin[i] = m.end[i]
					p := ch.pos()
					for m.begin[i] > 0 && p > 0 && m.begin[i] != p+1 && ch.idx(m.begin[i]-1) == ch.idx(p-1) {
						m.begin[i]--
						p--
					}
				}
				if m.end[i] == m.begin[i] {
					m.begin[i] = 0
					m.end[i] = 0
				}
				break
			}
		}
		m.ptr.set(h, ch.pos())
	}

	bp := ch.bpos()
	cur := ch.cur()
	for i := 0; i < 4; i++ {
		if m.end[i] != 0 && ((ch.idx(m.end[i])+256)>>(8-bp)) != cur {
			m.begin[i] = 0
			m.end[i] = 0
		}
	}

	n0, n1 := 0, 0
	for i := 0; i < 4; i++ {
		if m.end[i] != 0 {
			wt := m.end[i] - m.begin[i]
			wt = wt * wt / 4
			if wt > 511 {
				wt = 511
			}
			y := (ch.idx(m.end[i]) >> (7 - bp)) & 1
			if y != 0 {
				n1 += int(wt)
			} else {
				n0 += int(wt)
			}
		}
	}
	mm.write(n0, n1)
}

// recordModel detects fixed-length record intervals (MEM >= 4).
type recordModel struct {
	t0, t1, t2, t3, t4 counterMap
	repeat1, repeat2   int
}

func newRecordModel(mem int) *recordModel {
	if mem < 4 {
		return nil
	}
	sz := 16 + mem - b2i(mem >= 6)
	return &recordModel{
		t0:      newCounterMap(sz, mem),
		t1:      newCounterMap(sz, mem),
		t2:      newCounterMap(sz, mem),
		t3:      newCounterMap(sz, mem),
		t4:      newCounterMap(sz, mem),
		repeat1: 2,
		repeat2: 3,
	}
}

func (rm *recordModel) model(ch *chState, h *paqHash, mm *multiMixer, r *rng) {
	if ch.bpos() == 0 {
		c := uint8(ch.at(1))
		d1 := int(int32(ch.posChar(c, 0) - ch.posChar(c, 1)))
		d2 := int(int32(ch.posChar(c, 1) - ch.posChar(c, 2)))
		d3 := int(int32(ch.posChar(c, 2) - ch.posChar(c, 3)))
		if d1 > 1 && d1 == d2 && d2 == d3 {
			if d1 == rm.repeat1 {
				rm.repeat1, rm.repeat2 = rm.repeat2, rm.repeat1
			} else if d1 != rm.repeat2 {
				rm.repeat1 = rm.repeat2
				rm.repeat2 = d1
			}
		}
		r1, r2 := rm.repeat1, rm.repeat2
		if r1 > r2 {
			r1, r2 = r2, r1
		}
		rm.t0.update(h.h3(uint8(ch.at(r1)), uint8(ch.at(r1*2)), uint8(r1)), ch, r)
		rm.t1.update(h.h3(uint8(ch.at(1)), uint8(ch.at(r1)), uint8(r1)), ch, r)
		rm.t2.update(h.h2(uint8(ch.at(r1)), uint8(ch.pos()%uint32(r1))), ch, r)
		rm.t3.update(h.h3(uint8(ch.at(r2)), uint8(ch.at(r2*2)), uint8(r2)), ch, r)
		rm.t4.update(h.h3(uint8(ch.at(1)), uint8(ch.at(r2)), uint8(r2)), ch, r)
	}
	rm.t0.write(ch, h, mm)
	rm.t1.write(ch, h, mm)
	rm.t2.write(ch, h, mm)
	rm.t3.write(ch, h, mm)
	rm.t4.write(ch, h, mm)
}

// sparseModel models order-2 contexts with gaps (MEM >= 4).
type sparseModel struct {
	t [9]counterMap
}

func newSparseModel(mem int) *sparseModel {
	if mem < 4 {
		return nil
	}
	sz := mem + 15 - b2i(mem >= 6)
	sm := &sparseModel{}
	for i := 0; i < 9; i++ {
		sm.t[i] = newCounterMap(sz, mem)
	}
	return sm
}

func (sm *sparseModel) model(ch *chState, h *paqHash, mm *multiMixer, r *rng) {
	if ch.bpos() == 0 {
		c1 := uint8(ch.at(1))
		c2 := uint8(ch.at(2))
		c3 := uint8(ch.at(3))
		c4 := uint8(ch.at(4))
		c5 := uint8(ch.at(5))
		c6 := uint8(ch.at(6))
		sm.t[0].update(h.h2(c1, c3), ch, r)
		sm.t[1].update(h.h2(c1, c4), ch, r)
		sm.t[2].update(h.h2(c1, c5), ch, r)
		sm.t[3].update(h.h2(c1, c6), ch, r)
		sm.t[4].update(h.h2(c2, c3), ch, r)
		sm.t[5].update(h.h2(c2, c4), ch, r)
		sm.t[6].update(h.h2(c3, c4), ch, r)
		gap := int(int32(ch.pos() - ch.posChar(c1, 2)))
		if gap > 255 {
			gap = 255
		}
		sm.t[7].update(h.h2(c1, uint8(gap)), ch, r)
		sm.t[8].update(h.h3(c1, c2, uint8(gap)), ch, r)
	}
	for i := 0; i < 9; i++ {
		sm.t[i].write(ch, h, mm)
	}
}

// analogModel models audio, RGB images, grayscale, and CCITT fax data (MEM >= 4).
type analogModel struct {
	t    [7]counterMap
	pos3 int
}

func newAnalogModel(mem int) *analogModel {
	if mem < 4 {
		return nil
	}
	sz := mem + 13
	am := &analogModel{}
	for i := 0; i < 7; i++ {
		am.t[i] = newCounterMap(sz, mem)
	}
	return am
}

func (am *analogModel) model(ch *chState, h *paqHash, mm *multiMixer, r *rng) {
	if ch.bpos() == 0 {
		am.pos3++
		if am.pos3 == 3 {
			am.pos3 = 0
		}
		am.t[0].update(h.h3(uint8(ch.at(2)/4), uint8(ch.at(4)/4), uint8(ch.pos()%2)), ch, r)
		am.t[1].update(h.h3(uint8(ch.at(2)/16), uint8(ch.at(4)/16), uint8(ch.pos()%2)), ch, r)
		am.t[2].update(h.h4(uint8(ch.at(2)/4), uint8(ch.at(4)/4), uint8(ch.at(8)/4), uint8(ch.pos()%4)), ch, r)
		am.t[3].update(h.h3(uint8(ch.at(3)), uint8(ch.at(6)/4), uint8(am.pos3)), ch, r)
		am.t[4].update(h.h4(uint8(ch.at(1)/16), uint8(ch.at(2)/16), uint8(ch.at(3)/4), uint8(am.pos3)), ch, r)
		am.t[5].update(h.h3(uint8(ch.at(1)/2), uint8(ch.at(2)/8), uint8(ch.at(3)/32)), ch, r)
		am.t[6].update(h.h2(uint8(ch.at(216)), uint8(ch.at(432))), ch, r)
	}
	am.t[0].write(ch, h, mm)
	am.t[1].add(ch, h, mm)
	am.t[2].add(ch, h, mm)
	am.t[3].write(ch, h, mm)
	am.t[4].add(ch, h, mm)
	am.t[5].write(ch, h, mm)
	am.t[6].write(ch, h, mm)
}

// wordModel models whitespace-delimited and alphabetic words (MEM >= 4).
type wordModel struct {
	t    [6]counterMap
	cxt  [3]uint32
	word [3]uint32
}

func newWordModel(mem int) *wordModel {
	if mem < 4 {
		return nil
	}
	sz := mem + 17 - b2i(mem >= 6)
	wm := &wordModel{}
	for i := 0; i < 6; i++ {
		wm.t[i] = newCounterMap(sz, mem)
	}
	return wm
}

func isASCIIAlpha(c uint32) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func toASCIILower(c uint32) uint8 {
	if c >= 'A' && c <= 'Z' {
		return uint8(c + ('a' - 'A'))
	}
	return uint8(c)
}

func (wm *wordModel) model(ch *chState, h *paqHash, mm *multiMixer, r *rng) {
	if ch.bpos() == 0 {
		c := ch.at(1)
		if c > 32 {
			wm.cxt[0] ^= h.h2(uint8(wm.cxt[0]), uint8(c))
		} else if wm.cxt[0] != 0 {
			wm.cxt[2] = wm.cxt[1]
			wm.cxt[1] = wm.cxt[0]
			wm.cxt[0] = 0
		}
		if isASCIIAlpha(c) || c >= 192 {
			wm.word[0] ^= h.h3(uint8(wm.word[0]), toASCIILower(c), 1)
		} else {
			wm.word[2] = wm.word[1]
			wm.word[1] = wm.word[0]
			wm.word[0] = 0
		}
		wm.t[0].update(wm.cxt[0], ch, r)
		wm.t[1].update(wm.cxt[1]+wm.cxt[0], ch, r)
		wm.t[2].update(wm.cxt[2]+wm.cxt[0], ch, r)
		wm.t[3].update(wm.word[0], ch, r)
		wm.t[4].update(wm.word[1]+wm.word[0], ch, r)
		wm.t[5].update(wm.word[2]+wm.word[0], ch, r)
	}
	for i := 0; i < 6; i++ {
		wm.t[i].write(ch, h, mm)
	}
}

// exeModel models x86 relative CALL (0xE8) 32-bit operands (MEM >= 3).
type exeModel struct {
	t [256]struct {
		a uint32
		n uint8
	}
}

func (em *exeModel) model(ch *chState, mm *multiMixer) {
	if ch.bpos() == 0 {
		if ch.at(5) == 0xe8 && (ch.at(1) == 0 || ch.at(1) == 0xff) {
			a := ch.at(4) + (ch.at(3) << 8) + (ch.at(2) << 16) + (ch.at(1) << 24) + ch.pos() - 5
			idx := a & 0xff
			if em.t[idx].a == a && em.t[idx].n < 255 {
				em.t[idx].n++
			} else {
				em.t[idx].a = a
				em.t[idx].n = 1
			}
		}
	}

	n0, n1 := 0, 0
	bp := ch.bpos()

	// 4th byte of address
	if ch.at(4) == 0xe8 {
		idx := (ch.at(3) + ch.pos() - 4) & 0xff
		if em.t[idx].n > 0 {
			rel := em.t[idx].a - ch.pos() + 4
			ck := (((rel & 0xff000000) >> 8) + 0x1000000) >> (24 - bp)
			y := (rel >> (31 - bp)) & 1
			if ch.cur() == ck && ch.at(1) == ((rel>>16)&0xff) {
				if y != 0 {
					n1 = int(em.t[idx].n) * 16
				} else {
					n0 = int(em.t[idx].n) * 16
				}
			}
		}
	}

	// 3rd byte of address (intentionally independent if, matching posix.cc)
	if ch.at(3) == 0xe8 {
		idx := (ch.at(2) + ch.pos() - 3) & 0xff
		if em.t[idx].n > 0 {
			rel := em.t[idx].a - ch.pos() + 3
			ck := ((rel & 0xff0000) + 0x1000000) >> (24 - bp)
			y := (rel >> (23 - bp)) & 1
			if ch.cur() == ck && ch.at(1) == ((rel>>8)&0xff) {
				if y != 0 {
					n1 = int(em.t[idx].n) * 4
				} else {
					n0 = int(em.t[idx].n) * 4
				}
			}
		}
	} else if ch.at(2) == 0xe8 {
		// 2nd byte of address
		idx := (ch.at(1) + ch.pos() - 2) & 0xff
		if em.t[idx].n > 0 {
			rel := em.t[idx].a - ch.pos() + 2
			ck := ((rel & 0xff00) + 0x10000) >> (16 - bp)
			y := (rel >> (15 - bp)) & 1
			if ch.cur() == ck {
				if y != 0 {
					n1 = int(em.t[idx].n)
				} else {
					n0 = int(em.t[idx].n)
				}
			}
		}
	}

	mm.write(n0, n1)
}

package kgb

import (
	"bufio"
	"io"
	"math"
)

const (
	sse1     = 256 * 4 * 2
	sse2     = 32
	sseScale = 1024 / sse2 // 32
)

var sseMapTable [pscale]uint16

func init() {
	for i := 0; i < pscale; i++ {
		p := int(64*math.Log((float64(i)+0.5)/(float64(pscale)-0.5-float64(i))) + 512)
		if p > 1023 {
			p = 1023
		}
		if p < 0 {
			p = 0
		}
		sseMapTable[i] = uint16(p)
	}
}

type sseContext struct {
	c1 uint8
	n  uint8
}

func (s *sseContext) p() uint32 {
	return uint32(pscale*(int(s.c1)*64+1)/(int(s.n)*64+2))
}

func (s *sseContext) update(y int) {
	if y != 0 {
		s.c1++
	}
	s.n++
	if s.n > 254 {
		s.c1 /= 2
		s.n /= 2
	}
}

type predictor struct {
	mem int
	r   *rng
	h   *paqHash
	ch  *chState
	mm  *multiMixer

	charM   *charModel
	matchM  *matchModel
	recordM *recordModel
	sparseM *sparseModel
	analogM *analogModel
	wordM   *wordModel
	exeM    exeModel

	sse     *[sse1][sse2 + 1]sseContext
	nextp   uint32
	ssep    uint32
	context uint32
}

func newPredictor(mem int) *predictor {
	r := newRNG()
	h := newPAQHash(r)
	ch := newChState(mem)
	mm := newMultiMixer(mem)

	p := &predictor{
		mem:     mem,
		r:       r,
		h:       h,
		ch:      ch,
		mm:      mm,
		charM:   newCharModel(mem),
		matchM:  newMatchModel(mem),
		recordM: newRecordModel(mem),
		sparseM: newSparseModel(mem),
		analogM: newAnalogModel(mem),
		wordM:   newWordModel(mem),
		nextp:   pscale / 2,
		ssep:    512,
		context: 0,
	}

	if mem >= 1 {
		p.sse = new([sse1][sse2 + 1]sseContext)
		const N = pscale
		oldp := sse2 + 1
		for i := N - 1; i >= 0; i-- {
			pv := (int(sseMapTable[i*pscale/N]) + sseScale/2) / sseScale
			n := 1 + N*N/((i+1)*(N-i))
			if n > 254 {
				n = 254
			}
			c1 := (i*n + N/2) / N
			for j := oldp - 1; j >= pv; j-- {
				for k := 0; k < sse1; k++ {
					p.sse[k][j].n = uint8(n)
					p.sse[k][j].c1 = uint8(c1)
				}
			}
			oldp = pv
		}
	}

	return p
}

func (p *predictor) prob() uint32 {
	return p.nextp
}

func (p *predictor) update(y int) {
	if p.mem >= 1 {
		bin := p.ssep / sseScale
		p.sse[p.context][bin].update(y)
		p.sse[p.context][bin+1].update(y)
	}

	p.mm.update(y, p.r)

	p.ch.update(y)
	// DefaultModel: write(1, 1)
	p.mm.write(1, 1)
	p.charM.model(p.ch, p.h, p.mm, p.r)
	if p.mem >= 2 {
		p.matchM.model(p.ch, p.mm)
	}
	if p.mem >= 4 {
		p.recordM.model(p.ch, p.h, p.mm, p.r)
		p.sparseM.model(p.ch, p.h, p.mm, p.r)
		p.analogM.model(p.ch, p.h, p.mm, p.r)
		p.wordM.model(p.ch, p.h, p.mm, p.r)
	}
	if p.mem >= 3 {
		p.exeM.model(p.ch, p.mm)
	}

	p.nextp = uint32(p.mm.predict(p.ch))

	if p.mem >= 1 {
		p.context = (p.ch.cur()*4+p.ch.at(1)/64)*2 + uint32(b2i(p.ch.posChar(0, 3) < p.ch.posChar(32, 3)))
		p.ssep = uint32(sseMapTable[p.nextp])
		wt := p.ssep % sseScale
		idx := p.ssep / sseScale
		interp := (p.sse[p.context][idx].p()*(sseScale-wt) + p.sse[p.context][idx+1].p()*wt) / sseScale
		p.nextp = (interp*3 + p.nextp) / 4
	}
}

// paq6Decoder implements PAQ6v2 binary arithmetic decompression as an io.Reader.
type paq6Decoder struct {
	pred *predictor
	br   *bufio.Reader
	x1   uint32
	x2   uint32
	x    uint32
}

func newPAQ6Decoder(mem int, r io.Reader) *paq6Decoder {
	br := bufio.NewReader(r)
	d := &paq6Decoder{
		pred: newPredictor(mem),
		br:   br,
		x1:   0,
		x2:   0xffffffff,
	}
	for i := 0; i < 4; i++ {
		b, err := br.ReadByte()
		if err != nil {
			b = 0 // PAQ6v2 EOF padding fix
		}
		d.x = (d.x << 8) + uint32(b)
	}
	return d
}

func (d *paq6Decoder) decodeBit() int {
	p := d.pred.prob()*(4096/pscale) + 2048/pscale
	xdiff := d.x2 - d.x1
	xmid := d.x1
	if xdiff >= 0x4000000 {
		xmid += (xdiff >> 12) * p
	} else if xdiff >= 0x100000 {
		xmid += ((xdiff >> 6) * p) >> 6
	} else {
		xmid += (xdiff * p) >> 12
	}

	y := 0
	if d.x <= xmid {
		y = 1
		d.x2 = xmid
	} else {
		d.x1 = xmid + 1
	}
	d.pred.update(y)

	for ((d.x1 ^ d.x2) & 0xff000000) == 0 {
		d.x1 <<= 8
		d.x2 = (d.x2 << 8) + 255
		b, err := d.br.ReadByte()
		if err != nil {
			b = 0
		}
		d.x = (d.x << 8) + uint32(b)
	}
	return y
}

func (d *paq6Decoder) decodeByte() byte {
	var c uint32
	for i := 0; i < 8; i++ {
		c = c + c + uint32(d.decodeBit())
	}
	return byte(c)
}

func (d *paq6Decoder) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = d.decodeByte()
	}
	return len(p), nil
}

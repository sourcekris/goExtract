package ace

import (
	"errors"
	"fmt"
	"math/bits"
)

// --- ACE 2.0 SOUND mode ---

const (
	soundRunLenCodes = 32
	soundTypeCode    = 256 + soundRunLenCodes
	soundNumCodes    = 256 + soundRunLenCodes + 1
	soundMaxWidth    = 10
)

var (
	soundNumChannels = [4]int{1, 2, 3, 3}
	soundUseChannels = [4][4]int{
		{0, 0, 0, 0},
		{0, 1, 0, 1},
		{0, 1, 0, 2},
		{1, 0, 2, 0},
	}
	soundQuantizer [256]int
)

func init() {
	for i := 1; i <= 128; i++ {
		bl := bits.Len(uint(i))
		soundQuantizer[i&0xFF] = bl
		soundQuantizer[(256-i)&0xFF] = bl
	}
}

type soundSymReader struct {
	trees      []*huffTree
	symsToRead int
}

func (sr *soundSymReader) readSymbol(bs *aceBitStream, model int) (int, error) {
	if sr.symsToRead == 0 {
		for i := range sr.trees {
			t, err := readHuffTree(bs, soundMaxWidth, soundNumCodes)
			if err != nil {
				return 0, err
			}
			sr.trees[i] = t
		}
		cnt, err := bs.readBits(15)
		if err != nil {
			return 0, err
		}
		sr.symsToRead = int(cnt)
		if sr.symsToRead == 0 {
			return 0, errors.New("ace/sound: zero symbol block size")
		}
	}
	sr.symsToRead--
	return sr.trees[model].readSymbol(bs)
}

type soundChannel struct {
	sr             *soundSymReader
	modelBase      int
	predDifCnt     [2]int
	lastPredDifCnt [2]int
	rarDifCnt      [4]int
	rarCoeff       [4]int
	rarDif         [9]int
	byteCount      int
	lastSample     int
	lastDelta      int
	adaptModelCnt  int
	adaptModelUse  int
	getState       int
	getCode        int
}

func (ch *soundChannel) get(bs *aceBitStream) (byte, *aceMode, error) {
	if ch.getState != 2 {
		model := ch.getState << 1
		if model == 0 {
			model += ch.adaptModelUse
		}
		model += ch.modelBase
		code, err := ch.sr.readSymbol(bs, model)
		if err != nil {
			return 0, nil, err
		}
		ch.getCode = code
		if code == soundTypeCode {
			m, err := readAceMode(bs)
			return 0, m, err
		}
	}

	var value int
	switch ch.getState {
	case 0:
		if ch.getCode >= soundRunLenCodes {
			value = ch.getCode - soundRunLenCodes
			ch.adaptModelCnt = ((ch.adaptModelCnt * 7) >> 3) + value
			if ch.adaptModelCnt > 40 {
				ch.adaptModelUse = 1
			} else {
				ch.adaptModelUse = 0
			}
		} else {
			ch.getState = 2
		}
	case 1:
		value = ch.getCode
		ch.getState = 0
	}

	if ch.getState == 2 {
		if ch.getCode == 0 {
			ch.getState = 1
		} else {
			ch.getCode--
		}
		value = 0
	}

	if value&1 != 0 {
		return byte(255 - (value >> 1)), nil, nil
	}
	return byte(value >> 1), nil, nil
}

func (ch *soundChannel) getPredictedSample() int {
	v := (8*ch.lastSample +
		ch.rarCoeff[0]*ch.rarDifCnt[0] +
		ch.rarCoeff[1]*ch.rarDifCnt[1] +
		ch.rarCoeff[2]*ch.rarDifCnt[2] +
		ch.rarCoeff[3]*ch.rarDifCnt[3]) >> 3
	return int(byte(v))
}

func (ch *soundChannel) rarPredict() int {
	if ch.predDifCnt[0] > ch.predDifCnt[1] {
		return ch.lastSample
	}
	return ch.getPredictedSample()
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (ch *soundChannel) rarAdjust(sample int) {
	ch.byteCount++
	predSample := ch.getPredictedSample()
	predDif := int(int8(predSample-sample)) << 3
	ch.rarDif[0] += absInt(predDif - ch.rarDifCnt[0])
	ch.rarDif[1] += absInt(predDif + ch.rarDifCnt[0])
	ch.rarDif[2] += absInt(predDif - ch.rarDifCnt[1])
	ch.rarDif[3] += absInt(predDif + ch.rarDifCnt[1])
	ch.rarDif[4] += absInt(predDif - ch.rarDifCnt[2])
	ch.rarDif[5] += absInt(predDif + ch.rarDifCnt[2])
	ch.rarDif[6] += absInt(predDif - ch.rarDifCnt[3])
	ch.rarDif[7] += absInt(predDif + ch.rarDifCnt[3])
	ch.rarDif[8] += absInt(predDif)

	ch.lastDelta = int(int8(sample - ch.lastSample))
	ch.predDifCnt[0] += soundQuantizer[(predDif>>3)&0xFF]
	ch.predDifCnt[1] += soundQuantizer[(ch.lastSample-sample)&0xFF]
	ch.lastSample = sample

	if ch.byteCount&0x1F == 0 {
		minDif := 0xFFFF
		minPos := 8
		for i := 8; i >= 0; i-- {
			if ch.rarDif[i] <= minDif {
				minDif = ch.rarDif[i]
				minPos = i
			}
			ch.rarDif[i] = 0
		}
		if minPos != 8 {
			i := minPos >> 1
			if minPos&1 == 0 {
				if ch.rarCoeff[i] >= -16 {
					ch.rarCoeff[i]--
				}
			} else {
				if ch.rarCoeff[i] <= 16 {
					ch.rarCoeff[i]++
				}
			}
		}
		if ch.byteCount&0xFF == 0 {
			for i := 0; i < 2; i++ {
				ch.predDifCnt[i] -= ch.lastPredDifCnt[i]
				ch.lastPredDifCnt[i] = ch.predDifCnt[i]
			}
		}
	}

	ch.rarDifCnt[3] = ch.rarDifCnt[2]
	ch.rarDifCnt[2] = ch.rarDifCnt[1]
	ch.rarDifCnt[1] = ch.lastDelta - ch.rarDifCnt[0]
	ch.rarDifCnt[0] = ch.lastDelta
}

type soundDecoder struct {
	mode     int
	channels []*soundChannel
}

func (sd *soundDecoder) reinit(mode int) {
	sd.mode = mode - modeSound8
	nCh := soundNumChannels[sd.mode]
	sr := &soundSymReader{trees: make([]*huffTree, nCh*3)}
	sd.channels = make([]*soundChannel, nCh)
	for i := 0; i < nCh; i++ {
		sd.channels[i] = &soundChannel{sr: sr, modelBase: 3 * i}
	}
}

func (sd *soundDecoder) read(bs *aceBitStream, wantSize int) ([]byte, *aceMode, error) {
	limit := wantSize &^ 3
	out := make([]byte, 0, limit)
	for i := 0; i < limit; i++ {
		ch := sd.channels[soundUseChannels[sd.mode][i&3]]
		val, nm, err := ch.get(bs)
		if err != nil {
			return nil, nil, err
		}
		if nm != nil {
			return out, nm, nil
		}
		sample := byte(int(val) + ch.rarPredict())
		out = append(out, sample)
		ch.rarAdjust(int(int8(sample)))
	}
	return out, nil, nil
}

// --- ACE 2.0 PIC mode ---

var (
	picDifBitWidth [256]int
	picQuant       [511]int
	picQuant9      [511]int
	picQuant81     [511]int
)

func init() {
	for i := 0; i < 128; i++ {
		picDifBitWidth[i] = bits.Len(uint(2 * i))
	}
	for i := -128; i < 0; i++ {
		picDifBitWidth[i&0xFF] = bits.Len(uint(-2*i - 1))
	}
	for d := -255; d <= 255; d++ {
		var q int
		switch {
		case d < -20:
			q = -4
		case d < -6:
			q = -3
		case d < -2:
			q = -2
		case d < 0:
			q = -1
		case d == 0:
			q = 0
		case d < 3:
			q = 1
		case d < 7:
			q = 2
		case d < 21:
			q = 3
		default:
			q = 4
		}
		idx := d + 255
		picQuant[idx] = q
		picQuant9[idx] = 9 * q
		picQuant81[idx] = 81 * q
	}
}

type picErrCtx struct {
	usedCounter     int
	predictorNumber int
	averageCounter  int
	errorCounters   [4]int
}

type picErrModel [365]picErrCtx

func newPicErrModel() *picErrModel {
	m := &picErrModel{}
	for i := range m {
		m[i].averageCounter = 4
	}
	return m
}

type pixelDecoder struct {
	kind   int // 0, 1, or 2
	a, b   int
	c, d   int
	x      int
}

func newPixelDecoder(kind int) pixelDecoder {
	if kind == 0 {
		return pixelDecoder{kind: 0}
	}
	return pixelDecoder{kind: kind, a: 128, b: 128, c: 128, x: 128}
}

func (pd *pixelDecoder) shift() {
	pd.c = pd.a
	pd.a = pd.d
	pd.b = pd.x
}

func (pd *pixelDecoder) updateD(thisD, refD int) {
	switch pd.kind {
	case 0:
		pd.d = thisD
	case 1:
		pd.d = int(byte(128 + thisD - refD))
	case 2:
		pd.d = int(byte(128 + thisD - ((refD * 11) >> 4)))
	}
}

func (pd *pixelDecoder) produce(refX int) byte {
	switch pd.kind {
	case 0:
		return byte(pd.x)
	case 1:
		return byte(pd.x + refX - 128)
	default:
		return byte(pd.x + ((refX * 11) >> 4) - 128)
	}
}

func (pd *pixelDecoder) predict(p int) int {
	switch p {
	case 0:
		return pd.a
	case 1:
		return pd.b
	case 2:
		return (pd.a + pd.b) >> 1
	default:
		return int(byte(pd.a + pd.b - pd.c))
	}
}

func (pd *pixelDecoder) contextIdx() int {
	ctx := picQuant81[255+pd.d-pd.a] + picQuant9[255+pd.a-pd.c] + picQuant[255+pd.c-pd.b]
	return absInt(ctx)
}

func (pd *pixelDecoder) updateX(bs *aceBitStream, ctx *picErrCtx) error {
	ctx.usedCounter++
	r := ctx.averageCounter / ctx.usedCounter
	eps, err := bs.readGolombRice(bits.Len(uint(r)), true)
	if err != nil {
		return err
	}
	predicted := pd.predict(ctx.predictorNumber)
	pd.x = int(byte(predicted + eps))

	ctx.averageCounter += absInt(eps)
	if ctx.usedCounter == 128 {
		ctx.usedCounter >>= 1
		ctx.averageCounter >>= 1
	}

	best := 0
	scale := false
	for i := 0; i < 4; i++ {
		diff := (pd.x - pd.predict(i)) & 0xFF
		ctx.errorCounters[i] += picDifBitWidth[diff]
		if ctx.errorCounters[i] < ctx.errorCounters[best] {
			best = i
		}
		if ctx.errorCounters[i] > 0x7F {
			scale = true
		}
	}
	ctx.predictorNumber = best
	if scale {
		for i := 0; i < 4; i++ {
			ctx.errorCounters[i] >>= 1
		}
	}
	return nil
}

type picDecoder struct {
	width    int
	planes   int
	model0   *picErrModel
	model1N  *picErrModel
	prevRow  []byte
	leftover []byte
}

func (p *picDecoder) reinit(bs *aceBitStream) error {
	w, err := bs.readGolombRice(12, false)
	if err != nil {
		return err
	}
	pl, err := bs.readGolombRice(2, false)
	if err != nil {
		return err
	}
	if w <= 0 || pl <= 0 || w > 1<<20 || pl > 64 {
		return fmt.Errorf("ace/pic: invalid dimensions width=%d planes=%d", w, pl)
	}
	p.width = w
	p.planes = pl
	p.model0 = newPicErrModel()
	p.model1N = newPicErrModel()
	p.prevRow = make([]byte, w+pl)
	p.leftover = nil
	return nil
}

func (p *picDecoder) decodeRow(bs *aceBitStream) ([]byte, error) {
	row := make([]byte, p.width+p.planes)
	n := len(p.prevRow)
	atPrev := func(idx int) int {
		if idx < 0 {
			idx += n
		}
		return int(p.prevRow[idx])
	}
	atRow := func(idx int) int {
		if idx < 0 {
			idx += len(row)
		}
		return int(row[idx])
	}

	for plane := 0; plane < p.planes; plane++ {
		var model *picErrModel
		var pd pixelDecoder
		if plane == 0 {
			model = p.model0
			pd = newPixelDecoder(0)
		} else {
			model = p.model1N
			kind, err := bs.readBits(2)
			if err != nil {
				return nil, err
			}
			if kind > 2 {
				return nil, fmt.Errorf("ace/pic: invalid pixel decoder %d", kind)
			}
			pd = newPixelDecoder(int(kind))
		}
		pd.updateD(atPrev(plane), atPrev(plane-1))

		for col := plane; col < p.width; col += p.planes {
			pd.shift()
			pd.updateD(atPrev(col+p.planes), atPrev(col+p.planes-1))
			ctx := &model[pd.contextIdx()]
			if err := pd.updateX(bs, ctx); err != nil {
				return nil, err
			}
			row[col] = pd.produce(atRow(col - 1))
		}
	}
	p.prevRow = row
	return row[:p.width], nil
}

func (p *picDecoder) read(bs *aceBitStream, wantSize int) ([]byte, *aceMode, error) {
	out := make([]byte, 0, wantSize)
	if len(p.leftover) > 0 {
		take := len(p.leftover)
		if take > wantSize {
			take = wantSize
		}
		out = append(out, p.leftover[:take]...)
		p.leftover = p.leftover[take:]
	}
	for len(out) < wantSize {
		flag, err := bs.readBits(1)
		if err != nil {
			return nil, nil, err
		}
		if flag == 0 {
			nm, err := readAceMode(bs)
			return out, nm, err
		}
		row, err := p.decodeRow(bs)
		if err != nil {
			return nil, nil, err
		}
		rem := wantSize - len(out)
		if len(row) <= rem {
			out = append(out, row...)
		} else {
			out = append(out, row[:rem]...)
			p.leftover = append(p.leftover[:0], row[rem:]...)
		}
	}
	return out, nil, nil
}

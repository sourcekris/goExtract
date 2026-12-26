package ace

import (
	"errors"
	"fmt"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	modeLZ77      = 0
	modeLZ77Delta = 1
	modeLZ77Exe   = 2
	modeSound8    = 3
	modeSound16   = 4
	modeSound32A  = 5
	modeSound32B  = 6
	modePic       = 7

	lzMaxCodeWidth  = 11
	lzMaxDistAtLen2 = 255
	lzMaxDistAtLen3 = 8191
	lzMinDicBits    = 10
	lzMaxDicBits    = 22
	lzMinDicSize    = 1 << lzMinDicBits
	lzMaxDicSize    = 1 << lzMaxDicBits
	lzTypeCode      = 260 + lzMaxDicBits + 1 // 283
	lzNumMainCodes  = 260 + lzMaxDicBits + 2 // 284
	lzNumLenCodes   = 255
)

type aceMode struct {
	mode      int
	deltaDist int
	deltaLen  int
	exeMode   int
}

func readAceMode(bs *aceBitStream) (*aceMode, error) {
	m, err := bs.readBits(8)
	if err != nil {
		return nil, err
	}
	am := &aceMode{mode: int(m)}
	switch am.mode {
	case modeLZ77Delta:
		dd, err := bs.readBits(8)
		if err != nil {
			return nil, err
		}
		dl, err := bs.readBits(17)
		if err != nil {
			return nil, err
		}
		am.deltaDist = int(dd)
		am.deltaLen = int(dl)
	case modeLZ77Exe:
		em, err := bs.readBits(8)
		if err != nil {
			return nil, err
		}
		am.exeMode = int(em)
	}
	return am, nil
}

type lzSymReader struct {
	mainTree   *huffTree
	lenTree    *huffTree
	symsToRead int
}

func (sr *lzSymReader) readMain(bs *aceBitStream) (int, error) {
	if sr.symsToRead == 0 {
		var err error
		sr.mainTree, err = readHuffTree(bs, lzMaxCodeWidth, lzNumMainCodes)
		if err != nil {
			return 0, err
		}
		sr.lenTree, err = readHuffTree(bs, lzMaxCodeWidth, lzNumLenCodes)
		if err != nil {
			return 0, err
		}
		cnt, err := bs.readBits(15)
		if err != nil {
			return 0, err
		}
		sr.symsToRead = int(cnt)
		if sr.symsToRead == 0 {
			return 0, errors.New("ace/lz77: zero symbol block size")
		}
	}
	sr.symsToRead--
	return sr.mainTree.readSymbol(bs)
}

func (sr *lzSymReader) readLen(bs *aceBitStream) (int, error) {
	return sr.lenTree.readSymbol(bs)
}

type distHist [4]int

func (d *distHist) appendDist(dist int) {
	d[0] = d[1]
	d[1] = d[2]
	d[2] = d[3]
	d[3] = dist
}

func (d *distHist) retrieve(offset int) int {
	idx := 3 - offset
	dist := d[idx]
	copy(d[idx:3], d[idx+1:4])
	d[3] = dist
	return dist
}

type lzDict struct {
	data    []byte
	dicSize int
}

func newLZDict() *lzDict {
	return &lzDict{dicSize: lzMinDicSize}
}

func (d *lzDict) setSize(sz int) {
	if sz > d.dicSize {
		d.dicSize = sz
	}
	if d.dicSize > lzMaxDicSize {
		d.dicSize = lzMaxDicSize
	}
}

func (d *lzDict) truncate() {
	if len(d.data) > 8*d.dicSize {
		keep := d.dicSize
		copy(d.data[:keep], d.data[len(d.data)-keep:])
		d.data = d.data[:keep]
	}
}

func (d *lzDict) register(buf []byte) {
	d.data = append(d.data, buf...)
	d.truncate()
}

func (d *lzDict) copyMatch(dist, n int) error {
	src := len(d.data) - dist
	if src < 0 || dist <= 0 {
		return fmt.Errorf("ace/lz77: match dist %d out of bounds (have %d)", dist, len(d.data))
	}
	for i := 0; i < n; i++ {
		d.data = append(d.data, d.data[src+i])
	}
	return nil
}

func (d *lzDict) copyOut(n int) []byte {
	if n <= 0 {
		d.truncate()
		return nil
	}
	out := make([]byte, n)
	copy(out, d.data[len(d.data)-n:])
	d.truncate()
	return out
}

type aceEngine struct {
	dict  *lzDict
	sr    lzSymReader
	hist  distHist
	sound soundDecoder
	pic   picDecoder
}

func newAceEngine() *aceEngine {
	return &aceEngine{dict: newLZDict()}
}

func (e *aceEngine) reinitLZ77() {
	e.sr = lzSymReader{}
	e.hist = distHist{}
}

func (e *aceEngine) readLZ77Block(bs *aceBitStream, wantSize int) ([]byte, *aceMode, error) {
	have := 0
	var nextMode *aceMode
	for have < wantSize {
		sym, err := e.sr.readMain(bs)
		if err != nil {
			return nil, nil, err
		}
		if sym <= 255 {
			e.dict.data = append(e.dict.data, byte(sym))
			have++
			continue
		}
		if sym < lzTypeCode {
			var copyDist, copyLen int
			if sym <= 259 {
				copyLen, err = e.sr.readLen(bs)
				if err != nil {
					return nil, nil, err
				}
				off := sym & 3
				copyDist = e.hist.retrieve(off)
				if off > 1 {
					copyLen += 3
				} else {
					copyLen += 2
				}
			} else {
				copyDist, err = bs.readKnownWidthUint(sym - 260)
				if err != nil {
					return nil, nil, err
				}
				copyLen, err = e.sr.readLen(bs)
				if err != nil {
					return nil, nil, err
				}
				e.hist.appendDist(copyDist)
				if copyDist <= lzMaxDistAtLen2 {
					copyLen += 2
				} else if copyDist <= lzMaxDistAtLen3 {
					copyLen += 3
				} else {
					copyLen += 4
				}
			}
			copyDist++
			if have+copyLen > wantSize {
				return nil, nil, errors.New("ace/lz77: match exceeds expected output size")
			}
			if err := e.dict.copyMatch(copyDist, copyLen); err != nil {
				return nil, nil, err
			}
			have += copyLen
			continue
		}
		if sym == lzTypeCode {
			nextMode, err = readAceMode(bs)
			if err != nil {
				return nil, nil, err
			}
			break
		}
		return nil, nil, fmt.Errorf("ace/lz77: invalid symbol %d", sym)
	}
	return e.dict.copyOut(have), nextMode, nil
}

func (e *aceEngine) decompressStored(raw []byte, origSize int64, dicSize int) ([]byte, error) {
	e.dict.setSize(dicSize)
	if int64(len(raw)) < origSize {
		return nil, errors.New("ace: truncated stored payload")
	}
	out := raw[:origSize]
	e.dict.register(out)
	return out, nil
}

func (e *aceEngine) decompressLZ77(raw []byte, origSize int64, dicSize int) ([]byte, error) {
	if origSize == 0 {
		return []byte{}, nil
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	e.dict.setSize(dicSize)
	e.reinitLZ77()
	bs := newAceBitStream(raw)

	for int64(len(out)) < origSize {
		chunk, nm, err := e.readLZ77Block(bs, int(origSize)-len(out))
		if err != nil {
			return nil, err
		}
		if nm != nil {
			return nil, errors.New("ace: unexpected mode switch in ACE 1.0 LZ77 stream")
		}
		if len(chunk) == 0 {
			return nil, errors.New("ace: zero-progress LZ77 decode")
		}
		out = append(out, chunk...)
	}
	return out, nil
}

func (e *aceEngine) decompressBlocked(raw []byte, origSize int64, dicSize int) ([]byte, error) {
	if origSize == 0 {
		return []byte{}, nil
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	e.dict.setSize(dicSize)
	e.reinitLZ77()
	bs := newAceBitStream(raw)

	var exeLeftover []byte
	var lastDelta byte
	var nextMode *aceMode
	mode := &aceMode{mode: modeLZ77}

	for int64(len(out)) < origSize {
		if nextMode != nil {
			if mode.mode != nextMode.mode {
				switch nextMode.mode {
				case modeSound8, modeSound16, modeSound32A, modeSound32B:
					e.sound.reinit(nextMode.mode)
				case modePic:
					if err := e.pic.reinit(bs); err != nil {
						return nil, err
					}
				}
			}
			mode = nextMode
			nextMode = nil
		}

		var outChunk []byte
		switch mode.mode {
		case modeLZ77Delta:
			if mode.deltaDist <= 0 || mode.deltaLen < 0 || mode.deltaLen > int(origSize)-len(out) {
				return nil, fmt.Errorf("ace/delta: invalid delta params dist=%d len=%d", mode.deltaDist, mode.deltaLen)
			}
			var delta []byte
			for len(delta) < mode.deltaLen {
				chunk, nm, err := e.readLZ77Block(bs, mode.deltaLen-len(delta))
				if err != nil {
					return nil, err
				}
				delta = append(delta, chunk...)
				if nm != nil {
					if nextMode != nil {
						return nil, errors.New("ace/delta: clobbered mode switch")
					}
					nextMode = nm
					if len(delta) == 0 {
						break
					}
				}
			}
			if len(delta) == 0 && nextMode != nil {
				continue
			}
			for i := range delta {
				delta[i] += lastDelta
				lastDelta = delta[i]
			}
			planeSize := mode.deltaLen / mode.deltaDist
			if planeSize <= 0 {
				return nil, errors.New("ace/delta: invalid plane size")
			}
			outChunk = make([]byte, 0, len(delta))
			for pPos := 0; pPos < planeSize; pPos++ {
				for plane := 0; plane < mode.deltaLen; plane += planeSize {
					if plane+pPos < len(delta) {
						outChunk = append(outChunk, delta[plane+pPos])
					}
				}
			}

		case modeLZ77, modeLZ77Exe:
			if len(exeLeftover) > 0 {
				outChunk = append(outChunk, exeLeftover...)
				exeLeftover = nil
			}
			want := int(origSize) - len(out) - len(outChunk)
			if want > 0 {
				var chunk []byte
				chunk, nextMode, err = e.readLZ77Block(bs, want)
				if err != nil {
					return nil, err
				}
				outChunk = append(outChunk, chunk...)
			}
			if mode.mode == modeLZ77Exe {
				basePos := len(out)
				i := 0
				for i+4 < len(outChunk) {
					switch outChunk[i] {
					case 0xE8:
						pos := uint32(basePos + i)
						if mode.exeMode == 0 {
							rel16 := uint16(outChunk[i+1]) | (uint16(outChunk[i+2]) << 8)
							rel16 -= uint16(pos)
							outChunk[i+1] = byte(rel16)
							outChunk[i+2] = byte(rel16 >> 8)
							i += 3
						} else {
							rel32 := uint32(outChunk[i+1]) |
								(uint32(outChunk[i+2]) << 8) |
								(uint32(outChunk[i+3]) << 16) |
								(uint32(outChunk[i+4]) << 24)
							rel32 -= pos
							outChunk[i+1] = byte(rel32)
							outChunk[i+2] = byte(rel32 >> 8)
							outChunk[i+3] = byte(rel32 >> 16)
							outChunk[i+4] = byte(rel32 >> 24)
							i += 5
						}
					case 0xE9:
						pos := uint16(basePos + i)
						rel16 := uint16(outChunk[i+1]) | (uint16(outChunk[i+2]) << 8)
						rel16 -= pos
						outChunk[i+1] = byte(rel16)
						outChunk[i+2] = byte(rel16 >> 8)
						i += 3
					default:
						i++
					}
				}
				// Hold trailing partial E8/E9 instruction for next block if more output remains.
				if int64(len(out)+len(outChunk)) < origSize {
					for ; i < len(outChunk); i++ {
						if outChunk[i] == 0xE8 || outChunk[i] == 0xE9 {
							exeLeftover = append([]byte(nil), outChunk[i:]...)
							outChunk = outChunk[:i]
							break
						}
					}
				}
			}

		case modeSound8, modeSound16, modeSound32A, modeSound32B:
			outChunk, nextMode, err = e.sound.read(bs, int(origSize)-len(out))
			if err != nil {
				return nil, err
			}
			e.dict.register(outChunk)

		case modePic:
			outChunk, nextMode, err = e.pic.read(bs, int(origSize)-len(out))
			if err != nil {
				return nil, err
			}
			e.dict.register(outChunk)

		default:
			return nil, fmt.Errorf("ace: unknown blocked mode %d", mode.mode)
		}

		if len(outChunk) == 0 && nextMode == nil {
			return nil, errors.New("ace: zero-progress blocked decode")
		}
		out = append(out, outChunk...)
	}

	if int64(len(out)) > origSize {
		out = out[:origSize]
	}
	return out, nil
}

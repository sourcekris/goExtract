package mar

import "fmt"

const (
	ariCodeBit  = 16
	ppmOrderBit = 4
)

type ariDecoder struct {
	br            *bitReader
	one           int
	half          int
	quarter       int
	threeQuarters int
	low           int
	high          int
	code          int
}

func newAriDecoder(br *bitReader) (*ariDecoder, error) {
	ad := &ariDecoder{
		br:            br,
		one:           1 << ariCodeBit,
		half:          (1 << ariCodeBit) >> 1,
		quarter:       (1 << ariCodeBit) >> 2,
		threeQuarters: ((1 << ariCodeBit) >> 1) + ((1 << ariCodeBit) >> 2),
		low:           0,
		high:          1 << ariCodeBit,
	}
	code, err := br.getBits(ariCodeBit)
	if err != nil {
		return nil, err
	}
	ad.code = code
	return ad, nil
}

func (ad *ariDecoder) getAriRange(symTot int) (int, error) {
	rng := ad.high - ad.low
	if rng <= 0 {
		return 0, fmt.Errorf("mar: invalid arithmetic decoder range")
	}
	return ((ad.code-ad.low+1)*symTot - 1) / rng, nil
}

func (ad *ariDecoder) skipAriRange(symLow, symHigh, symTot int) error {
	if symTot <= 0 {
		return fmt.Errorf("mar: invalid arithmetic symbol total %d", symTot)
	}
	rng := ad.high - ad.low
	ad.high = ad.low + symHigh*rng/symTot
	ad.low = ad.low + symLow*rng/symTot

	for {
		if ad.high <= ad.half {
			// Shift out MSB 0
		} else if ad.low >= ad.half {
			ad.code -= ad.half
			ad.low -= ad.half
			ad.high -= ad.half
		} else if ad.low >= ad.quarter && ad.high <= ad.threeQuarters {
			ad.code -= ad.quarter
			ad.low -= ad.quarter
			ad.high -= ad.quarter
		} else {
			break
		}

		bit, err := ad.br.getBit()
		if err != nil {
			return err
		}
		ad.code = ad.code + ad.code + bit
		ad.low += ad.low
		ad.high += ad.high
	}
	return nil
}

func (ad *ariDecoder) getEnd() error {
	if ad.low != 0 {
		if _, err := ad.br.getBit(); err != nil {
			return err
		}
	}
	if ad.high != ad.one {
		if _, err := ad.br.getBit(); err != nil {
			return err
		}
	}
	return nil
}

type ppmNode struct {
	char    int16
	freq    int16
	symTot  int16
	symEsc  int16
	son     *ppmNode
	brother *ppmNode
}

func decodePPM(br *bitReader, out []byte) error {
	n := len(out)
	order, err := br.getBits(ppmOrderBit)
	if err != nil {
		return err
	}

	ad, err := newAriDecoder(br)
	if err != nil {
		return err
	}
	root := &ppmNode{}

	contexts := make([]*ppmNode, order+1)
	contexts[0] = root

	for i := 0; i < n; i++ {
		var excluded [256]bool
		finalChar := -1
		foundContext := -1

		for o := order; o >= 0; o-- {
			if o > i {
				continue
			}
			ctx := contexts[o]
			if ctx == nil || ctx.son == nil {
				continue
			}

			symTot := 0
			symEsc := 0
			for node := ctx.son; node != nil; node = node.brother {
				if node.freq != 0 {
					if !excluded[uint8(node.char)] {
						symTot += int(node.freq)
					}
					symEsc++
				}
			}
			if symTot+symEsc == 0 {
				continue
			}

			symCode, err := ad.getAriRange(symTot + symEsc)
			if err != nil {
				return err
			}

			if symCode >= symTot {
				for node := ctx.son; node != nil; node = node.brother {
					if node.freq != 0 {
						excluded[uint8(node.char)] = true
					}
				}
				if err := ad.skipAriRange(symTot, symTot+symEsc, symTot+symEsc); err != nil {
					return err
				}
			} else {
				symLow := 0
				symHigh := 0
				var foundNode *ppmNode
				for node := ctx.son; node != nil; node = node.brother {
					if node.freq != 0 && !excluded[uint8(node.char)] {
						symHigh += int(node.freq)
						if symHigh > symCode {
							symLow = symHigh - int(node.freq)
							foundNode = node
							break
						}
					}
				}
				if foundNode == nil {
					return fmt.Errorf("mar: PPM symbol not found in context")
				}
				if err := ad.skipAriRange(symLow, symHigh, symTot+symEsc); err != nil {
					return err
				}
				finalChar = int(foundNode.char)
				foundContext = o
				break
			}
		}

		if foundContext == -1 {
			symTot := 0
			for c := 0; c < 256; c++ {
				if !excluded[c] {
					symTot++
				}
			}
			if symTot == 0 {
				return fmt.Errorf("mar: PPM all symbols excluded")
			}

			symCode, err := ad.getAriRange(symTot)
			if err != nil {
				return err
			}
			symLow := 0
			symHigh := 0
			var c int
			for c = 0; c < 256; c++ {
				if !excluded[c] {
					symHigh++
					if symHigh > symCode {
						symLow = symHigh - 1
						break
					}
				}
			}
			if c >= 256 {
				return fmt.Errorf("mar: PPM escape symbol out of range")
			}
			if err := ad.skipAriRange(symLow, symHigh, symTot); err != nil {
				return err
			}
			finalChar = c
		}

		out[i] = byte(finalChar)

		for o := order; o >= 0; o-- {
			if o > i {
				continue
			}
			ctx := contexts[o]
			if ctx == nil {
				continue
			}

			symTot := int(ctx.symTot)
			symEsc := int(ctx.symEsc)

			var charNode *ppmNode
			pred := &ctx.son
			for node := *pred; node != nil; node = *pred {
				if int(node.char) == finalChar {
					charNode = node
					break
				}
				pred = &node.brother
			}

			if charNode == nil {
				charNode = &ppmNode{
					char:    int16(finalChar),
					brother: ctx.son,
				}
				ctx.son = charNode
				symTot++
				symEsc++
			} else if charNode != ctx.son {
				*pred = charNode.brother
				charNode.brother = ctx.son
				ctx.son = charNode
			}

			charNode.freq++
			symTot++

			if symTot >= 4096 {
				symTot = 0
				symEsc = 0
				for node := ctx.son; node != nil; node = node.brother {
					node.freq >>= 1
					if node.freq != 0 {
						symTot += int(node.freq)
						symEsc++
					}
				}
			}

			ctx.symTot = int16(symTot)
			ctx.symEsc = int16(symEsc)

			if o < order {
				contexts[o+1] = charNode
			}
		}
	}

	return ad.getEnd()
}

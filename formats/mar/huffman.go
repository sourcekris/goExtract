package mar

import "fmt"

const (
	formatStore   = 0
	formatDelta   = 1
	formatHuffman = 2

	symbolMax = 1024
	lenMax    = 25
)

type hufSym struct {
	len  int
	code int
}

type codeLenData struct {
	hufSymNb    int
	codeMin     int
	hufSymIndex int
}

type hufTable struct {
	n           int
	lenMax      int
	format      int
	syms        []hufSym
	codeLen     [lenMax + 1]codeLenData
	hufSymArray [symbolMax]int
}

func newHufTable(n, maxLen, fmtType int) *hufTable {
	return &hufTable{
		n:      n,
		lenMax: maxLen,
		format: fmtType,
		syms:   make([]hufSym, n),
	}
}

func log2(n int) int {
	l := -1
	for n > 0 {
		l++
		n >>= 1
	}
	return l
}

func (ht *hufTable) compCodes() error {
	for i := 0; i <= ht.lenMax; i++ {
		ht.codeLen[i].hufSymNb = 0
		ht.codeLen[i].codeMin = 0
	}

	for i := 0; i < ht.n; i++ {
		l := ht.syms[i].len
		if l < 0 || l > ht.lenMax {
			return fmt.Errorf("mar: symbol length %d out of bounds [0..%d]", l, ht.lenMax)
		}
		if l != 0 {
			ht.codeLen[l].hufSymNb++
		}
	}

	lenMin := 0
	for lenMin < ht.lenMax && ht.codeLen[lenMin].hufSymNb == 0 {
		lenMin++
	}
	maxL := ht.lenMax
	for maxL > 0 && ht.codeLen[maxL].hufSymNb == 0 {
		maxL--
	}

	codeMin := 0
	for i := maxL; i > 0; i-- {
		ht.codeLen[i].codeMin = codeMin
		codeMin += ht.codeLen[i].hufSymNb
		if (codeMin & 1) != 0 {
			return fmt.Errorf("mar: invalid Huffman tree (codeMin=%d at len=%d)", codeMin, i)
		}
		codeMin >>= 1
	}

	for i := 0; i < ht.n; i++ {
		l := ht.syms[i].len
		if l != 0 {
			ht.syms[i].code = ht.codeLen[l].codeMin
			ht.codeLen[l].codeMin++
		}
	}

	for i := lenMin; i <= maxL; i++ {
		ht.codeLen[i].codeMin -= ht.codeLen[i].hufSymNb
	}
	return nil
}

func (ht *hufTable) compDecodeTable() error {
	lenMin := 0
	for lenMin < ht.lenMax && ht.codeLen[lenMin].hufSymNb == 0 {
		lenMin++
	}
	maxL := ht.lenMax
	for maxL > 0 && ht.codeLen[maxL].hufSymNb == 0 {
		maxL--
	}

	index := 0
	for i := lenMin; i <= maxL; i++ {
		ht.codeLen[i].hufSymIndex = index
		index += ht.codeLen[i].hufSymNb
	}
	if index > len(ht.hufSymArray) {
		return fmt.Errorf("mar: Huffman symbol count %d exceeds %d", index, len(ht.hufSymArray))
	}

	for i := 0; i < ht.n; i++ {
		l := ht.syms[i].len
		if l != 0 {
			ht.hufSymArray[ht.codeLen[l].hufSymIndex] = i
			ht.codeLen[l].hufSymIndex++
		}
	}

	for i := lenMin; i <= maxL; i++ {
		ht.codeLen[i].hufSymIndex -= ht.codeLen[i].codeMin + ht.codeLen[i].hufSymNb
	}
	return nil
}

func (ht *hufTable) getLens(br *bitReader) error {
	for i := 0; i < ht.n; i++ {
		ht.syms[i].len = 0
		ht.syms[i].code = 0
	}

	hufSymBit := log2(ht.n-1) + 1
	last, err := br.getBits(hufSymBit)
	if err != nil {
		return err
	}
	if last < 0 || last >= ht.n {
		return fmt.Errorf("mar: Huffman last symbol %d out of bounds (n=%d)", last, ht.n)
	}

	switch ht.format {
	case formatStore:
		lenBit := log2(ht.lenMax) + 1
		for i := 0; i <= last; i++ {
			l, err := br.getBits(lenBit)
			if err != nil {
				return err
			}
			ht.syms[i].len = l
		}
	case formatDelta:
		lenBit := log2(ht.lenMax) + 1
		currLen, err := br.getBits(lenBit)
		if err != nil {
			return err
		}
		ht.syms[0].len = currLen
		for i := 1; i <= last; i++ {
			bit, err := br.getBit()
			if err != nil {
				return err
			}
			if bit == 1 {
				ht.syms[i].len = 0
				continue
			}
			bit2, err := br.getBit()
			if err != nil {
				return err
			}
			if bit2 == 1 {
				ht.syms[i].len = currLen
				continue
			}
			bit3, err := br.getBit()
			if err != nil {
				return err
			}
			if bit3 == 0 {
				for {
					currLen--
					if currLen < 0 {
						return fmt.Errorf("mar: negative Huffman delta length")
					}
					b, err := br.getBit()
					if err != nil {
						return err
					}
					if b == 0 {
						break
					}
				}
			} else {
				for {
					currLen++
					if currLen > ht.lenMax {
						return fmt.Errorf("mar: Huffman delta length exceeds %d", ht.lenMax)
					}
					b, err := br.getBit()
					if err != nil {
						return err
					}
					if b == 0 {
						break
					}
				}
			}
			ht.syms[i].len = currLen
		}
	case formatHuffman:
		lenTable := newHufTable(lenMax+4, 15, formatStore)
		if err := lenTable.getLens(br); err != nil {
			return err
		}
		if err := lenTable.compCodes(); err != nil {
			return err
		}
		if err := lenTable.compDecodeTable(); err != nil {
			return err
		}

		currLen := -1
		for i := 0; i <= last; {
			code, err := lenTable.getHufSym(br)
			if err != nil {
				return err
			}
			switch code {
			case 0: // REPZ 3-10
				rep, err := br.getBits(3)
				if err != nil {
					return err
				}
				rep += 3
				for k := 0; k < rep && i <= last; k++ {
					ht.syms[i].len = 0
					i++
				}
			case 1: // REPZ 11-138
				rep, err := br.getBits(7)
				if err != nil {
					return err
				}
				rep += 11
				for k := 0; k < rep && i <= last; k++ {
					ht.syms[i].len = 0
					i++
				}
			case 2: // REP 3-6
				if currLen < 0 {
					return fmt.Errorf("mar: Huffman length repeat without prior length")
				}
				rep, err := br.getBits(2)
				if err != nil {
					return err
				}
				rep += 3
				for k := 0; k < rep && i <= last; k++ {
					ht.syms[i].len = currLen
					i++
				}
			default:
				currLen = code - 3
				ht.syms[i].len = currLen
				i++
			}
		}
	default:
		return fmt.Errorf("mar: unknown Huffman table format %d", ht.format)
	}
	return nil
}

func (ht *hufTable) getHufSym(br *bitReader) (int, error) {
	code := 0
	length := 0
	for {
		bit, err := br.getBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | bit
		length++
		if length > ht.lenMax {
			return 0, fmt.Errorf("mar: Huffman code length %d exceeds max %d", length, ht.lenMax)
		}
		if code < ht.codeLen[length].codeMin {
			continue
		}
		idx := code + ht.codeLen[length].hufSymIndex
		if idx < 0 || idx >= len(ht.hufSymArray) {
			return 0, fmt.Errorf("mar: Huffman decode index %d out of bounds", idx)
		}
		return ht.hufSymArray[idx], nil
	}
}

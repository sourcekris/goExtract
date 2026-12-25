package mar

import "fmt"

const (
	hufBlockSymbolNb = 257
	hufBlockLenMax   = 25
	hufBlockFormat   = formatDelta
	hufBlockSizeBit  = 16
	hufBlockTableBit = 3
)

func decodeBWT(br *bitReader, out []byte) error {
	n := len(out)
	if n == 0 {
		return nil
	}

	index, err := br.getBits(25)
	if err != nil {
		return err
	}
	if index < 0 || index >= n {
		return fmt.Errorf("mar: BWT primary index %d out of bounds (n=%d)", index, n)
	}

	hufBlock, err := getHufBlock(br)
	if err != nil {
		return err
	}

	l, err := decodeRLE(hufBlock, n)
	if err != nil {
		return err
	}

	decodeMTF(l)
	inverseBWT(l, out, index)
	return nil
}

func getHufBlock(br *bitReader) ([]uint16, error) {
	hufBlockSize, err := br.getBits(25)
	if err != nil {
		return nil, err
	}
	hufBlockSize++

	blockSize, err := br.getBits(hufBlockSizeBit)
	if err != nil {
		return nil, err
	}
	blockSize++

	tableBit, err := br.getBits(hufBlockTableBit)
	if err != nil {
		return nil, err
	}
	tableBit++

	tableNb, err := br.getBits(tableBit)
	if err != nil {
		return nil, err
	}
	tableNb++

	var hufBlock []uint16

	if tableBit == 2 && tableNb == 1 {
		ht := newHufTable(hufBlockSymbolNb, hufBlockLenMax, hufBlockFormat)
		for {
			bit, err := br.getBit()
			if err != nil {
				return nil, err
			}
			if bit == 0 {
				break
			}

			currBlockSize, err := br.getBits(hufBlockSizeBit)
			if err != nil {
				return nil, err
			}
			currBlockSize++

			if err := ht.getLens(br); err != nil {
				return nil, err
			}
			if err := ht.compCodes(); err != nil {
				return nil, err
			}
			if err := ht.compDecodeTable(); err != nil {
				return nil, err
			}

			for i := 0; i < currBlockSize; i++ {
				sym, err := ht.getHufSym(br)
				if err != nil {
					return nil, err
				}
				hufBlock = append(hufBlock, uint16(sym))
			}
		}
		return hufBlock, nil
	}

	blockNb := (hufBlockSize + blockSize - 1) / blockSize
	tables := make([]*hufTable, tableNb)
	for i := 0; i < tableNb; i++ {
		tables[i] = newHufTable(hufBlockSymbolNb, hufBlockLenMax, hufBlockFormat)
		if err := tables[i].getLens(br); err != nil {
			return nil, err
		}
		if err := tables[i].compCodes(); err != nil {
			return nil, err
		}
		if err := tables[i].compDecodeTable(); err != nil {
			return nil, err
		}
	}

	tableNo := make([]byte, blockNb)
	for i := 0; i < blockNb; i++ {
		count := 0
		for {
			bit, err := br.getBit()
			if err != nil {
				return nil, err
			}
			if bit == 0 {
				break
			}
			count++
			if count >= 256 {
				return nil, fmt.Errorf("mar: unary table selector overflow")
			}
		}
		tableNo[i] = byte(count)
	}

	decodeMTF(tableNo)

	totalRead := 0
	for i := 0; i < blockNb; i++ {
		if int(tableNo[i]) >= len(tables) {
			return nil, fmt.Errorf("mar: invalid Huffman table index %d (max %d)", tableNo[i], len(tables)-1)
		}
		t := tables[tableNo[i]]
		for j := 0; j < blockSize && totalRead < hufBlockSize; j++ {
			sym, err := t.getHufSym(br)
			if err != nil {
				return nil, err
			}
			hufBlock = append(hufBlock, uint16(sym))
			totalRead++
		}
	}

	return hufBlock, nil
}

func decodeRLE(hufBlock []uint16, n int) ([]byte, error) {
	l := make([]byte, n)
	blockPos := 0
	length := 0
	inc := 1

	for _, code := range hufBlock {
		if code == 0 {
			length += inc
			inc <<= 1
		} else if code == 1 {
			inc <<= 1
			length += inc
		} else {
			for length > 0 {
				if blockPos >= n {
					return nil, fmt.Errorf("mar: RLE decode overflow")
				}
				l[blockPos] = 0
				blockPos++
				length--
			}
			length = 0
			inc = 1
			if blockPos >= n {
				return nil, fmt.Errorf("mar: RLE decode overflow")
			}
			l[blockPos] = byte(code - 1)
			blockPos++
		}
	}

	for length > 0 {
		if blockPos >= n {
			return nil, fmt.Errorf("mar: RLE decode overflow")
		}
		l[blockPos] = 0
		blockPos++
		length--
	}

	if blockPos != n {
		return nil, fmt.Errorf("mar: RLE decoded length %d != expected %d", blockPos, n)
	}
	return l, nil
}

func decodeMTF(block []byte) {
	var m2f [256]byte
	for i := 0; i < 256; i++ {
		m2f[i] = byte(i)
	}
	for i := 0; i < len(block); i++ {
		j := int(block[i])
		c := m2f[j]
		block[i] = c
		for ; j > 0; j-- {
			m2f[j] = m2f[j-1]
		}
		m2f[0] = c
	}
}

func inverseBWT(l, s []byte, index int) {
	n := len(l)
	p := make([]int, n)
	var c [256]int

	for i := 0; i < n; i++ {
		ch := int(l[i])
		p[i] = c[ch]
		c[ch]++
	}

	sum := 0
	for ch := 0; ch < 256; ch++ {
		old := sum
		sum += c[ch]
		c[ch] = old
	}

	curr := index
	for j := n - 1; j >= 0; j-- {
		ch := int(l[curr])
		s[j] = l[curr]
		curr = c[ch] + p[curr]
	}
}

package ace

import (
	"errors"
	"fmt"
)

const (
	huffWidthWidthBits = 3
	huffMaxWidthWidth  = (1 << huffWidthWidthBits) - 1
)

type huffTree struct {
	codes    []int
	widths   []int
	maxWidth int
}

func (t *huffTree) readSymbol(bs *aceBitStream) (int, error) {
	code, err := bs.peekBits(t.maxWidth)
	if err != nil {
		return 0, err
	}
	if int(code) >= len(t.codes) {
		return 0, errors.New("ace: invalid huffman code")
	}
	sym := t.codes[code]
	if err := bs.skipBits(t.widths[sym]); err != nil {
		return 0, err
	}
	return sym, nil
}

// aceQuicksort replicates the exact unstable descending quicksort used by
// WinACE/UnACE (vital for tie-breaking identical code widths in Huffman trees).
func aceQuicksort(keys, values []int) {
	if len(keys) <= 1 {
		return
	}
	var sortRange func(left, right int)
	sortRange = func(left, right int) {
		newLeft := left
		newRight := right
		m := keys[right]
		for {
			for keys[newLeft] > m {
				newLeft++
			}
			for keys[newRight] < m {
				newRight--
			}
			if newLeft <= newRight {
				keys[newLeft], keys[newRight] = keys[newRight], keys[newLeft]
				values[newLeft], values[newRight] = values[newRight], values[newLeft]
				newLeft++
				newRight--
			}
			if newLeft >= newRight {
				break
			}
		}
		if left < newRight {
			if left < newRight-1 {
				sortRange(left, newRight)
			} else if keys[left] < keys[newRight] {
				keys[left], keys[newRight] = keys[newRight], keys[left]
				values[left], values[newRight] = values[newRight], values[left]
			}
		}
		if right > newLeft {
			if newLeft < right-1 {
				sortRange(newLeft, right)
			} else if keys[newLeft] < keys[right] {
				keys[newLeft], keys[right] = keys[right], keys[newLeft]
				values[newLeft], values[right] = values[right], values[newLeft]
			}
		}
	}
	sortRange(0, len(keys)-1)
}

func makeHuffTree(widths []int, maxWidth int) (*huffTree, error) {
	if len(widths) == 0 {
		return nil, errors.New("ace: empty huffman widths")
	}
	sortedSyms := make([]int, len(widths))
	sortedWidths := make([]int, len(widths))
	for i := range widths {
		sortedSyms[i] = i
		sortedWidths[i] = widths[i]
	}
	aceQuicksort(sortedWidths, sortedSyms)

	used := 0
	for used < len(sortedWidths) && sortedWidths[used] != 0 {
		used++
	}
	if used < 2 {
		widths[sortedSyms[0]] = 1
		sortedWidths[0] = 1
		if used == 0 {
			used = 1
		}
	}
	sortedSyms = sortedSyms[:used]
	sortedWidths = sortedWidths[:used]

	maxCodes := 1 << uint(maxWidth)
	codes := make([]int, 0, maxCodes)
	for i := len(sortedSyms) - 1; i >= 0; i-- {
		sym := sortedSyms[i]
		wdt := sortedWidths[i]
		if wdt <= 0 || wdt > maxWidth {
			return nil, fmt.Errorf("ace: huffman width %d exceeds max %d", wdt, maxWidth)
		}
		rep := 1 << uint(maxWidth-wdt)
		if len(codes)+rep > maxCodes {
			return nil, errors.New("ace: oversubscribed huffman tree")
		}
		for k := 0; k < rep; k++ {
			codes = append(codes, sym)
		}
	}
	return &huffTree{
		codes:    codes,
		widths:   widths,
		maxWidth: maxWidth,
	}, nil
}

func readHuffTree(bs *aceBitStream, maxWidth, numCodes int) (*huffTree, error) {
	nw, err := bs.readBits(9)
	if err != nil {
		return nil, err
	}
	numWidths := int(nw) + 1
	if numWidths > numCodes+1 {
		numWidths = numCodes + 1
	}
	lw, err := bs.readBits(4)
	if err != nil {
		return nil, err
	}
	uw, err := bs.readBits(4)
	if err != nil {
		return nil, err
	}
	lowerWidth := int(lw)
	upperWidth := int(uw)

	widthWidths := make([]int, upperWidth+1)
	for i := 0; i <= upperWidth; i++ {
		w, err := bs.readBits(huffWidthWidthBits)
		if err != nil {
			return nil, err
		}
		widthWidths[i] = int(w)
	}
	widthTree, err := makeHuffTree(widthWidths, huffMaxWidthWidth)
	if err != nil {
		return nil, err
	}

	widths := make([]int, 0, numWidths)
	for len(widths) < numWidths {
		sym, err := widthTree.readSymbol(bs)
		if err != nil {
			return nil, err
		}
		if sym < upperWidth {
			widths = append(widths, sym)
		} else {
			extra, err := bs.readBits(4)
			if err != nil {
				return nil, err
			}
			rep := int(extra) + 4
			if rem := numWidths - len(widths); rep > rem {
				rep = rem
			}
			for k := 0; k < rep; k++ {
				widths = append(widths, 0)
			}
		}
	}

	if upperWidth > 0 {
		for i := 1; i < len(widths); i++ {
			widths[i] = (widths[i] + widths[i-1]) % upperWidth
		}
	}
	for i := range widths {
		if widths[i] > 0 {
			widths[i] += lowerWidth
		}
	}
	return makeHuffTree(widths, maxWidth)
}

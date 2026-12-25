package asd

import (
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
)

type huffTree struct {
	numCodes     int
	count        []uint32
	highTree     []int
	lowTree      []int
	fromTree     []int
	counted      []bool
	huffCounter  int
	scaleCounter int
	rehuff       int
	rescale      int
}

func newHuffTree(numCodes, rehuffFactor, rescaleFactor int) *huffTree {
	t := &huffTree{
		numCodes: numCodes,
		count:    make([]uint32, numCodes*2),
		highTree: make([]int, numCodes),
		lowTree:  make([]int, numCodes),
		fromTree: make([]int, numCodes*2),
		counted:  make([]bool, numCodes*2),
		rehuff:   rehuffFactor * numCodes,
		rescale:  rescaleFactor * numCodes,
	}
	for i := 0; i < numCodes; i++ {
		t.count[i] = 1
	}
	t.buildTree()
	return t
}

func (t *huffTree) getLowest() int {
	minCount := uint32(0xFFFFFFFF)
	minIndex := 0
	for i := 0; i < t.numCodes*2; i++ {
		if !t.counted[i] && t.count[i] != 0 && t.count[i] < minCount {
			minCount = t.count[i]
			minIndex = i
		}
	}
	return minIndex
}

func (t *huffTree) buildTree() {
	for i := 0; i < t.numCodes*2; i++ {
		t.counted[i] = false
	}
	for i := t.numCodes; i < t.numCodes*2; i++ {
		t.count[i] = 0
	}

	nextNode := t.numCodes
	for nodesLeft := t.numCodes; nodesLeft > 1; nodesLeft-- {
		idx1 := t.getLowest()
		count1 := t.count[idx1]
		t.counted[idx1] = true

		idx2 := t.getLowest()
		t.count[nextNode] = t.count[idx2] + count1
		t.counted[idx2] = true

		t.lowTree[nextNode-t.numCodes] = idx1
		t.highTree[nextNode-t.numCodes] = idx2
		t.fromTree[idx1] = nextNode
		t.fromTree[idx2] = nextNode
		nextNode++
	}
}

func (t *huffTree) rescaleCounts() {
	for i := 0; i < t.numCodes; i++ {
		t.count[i] >>= 1
		if t.count[i] == 0 {
			t.count[i] = 1
		}
	}
}

func (t *huffTree) getCode(br *bitreader.MSBReader) (int, error) {
	node := t.numCodes*2 - 2
	for steps := 0; steps < t.numCodes*2; steps++ {
		bit, err := br.ReadBit()
		if err != nil {
			return -1, err
		}
		idx := node - t.numCodes
		if idx < 0 || idx >= len(t.highTree) {
			return -1, errors.New("asd: corrupt Huffman tree state")
		}
		if bit == 1 {
			node = t.highTree[idx]
		} else {
			node = t.lowTree[idx]
		}
		if node < t.numCodes {
			break
		}
	}
	if node < 0 || node >= t.numCodes {
		return -1, errors.New("asd: failed to decode Huffman symbol")
	}

	t.count[node]++
	t.huffCounter++
	t.scaleCounter++

	if t.huffCounter > t.rehuff {
		t.buildTree()
		t.huffCounter = 0
	}
	if t.scaleCounter > t.rescale {
		t.scaleCounter = 0
		t.rescaleCounts()
	}
	return node, nil
}

// decompressV2 decodes an ASD 0.2.0 Adaptive Huffman + LZSS solid stream.
func decompressV2(r io.Reader, disp *solidDispatcher) error {
	if len(disp.hdr.files) == 0 {
		return nil
	}

	br := bitreader.NewMSB(r)

	const minHit = 2
	windowBits, err := br.ReadBits(4)
	if err != nil {
		return err
	}
	bufferBits, err := br.ReadBits(5)
	if err != nil {
		return err
	}
	offRescale, err := br.ReadBits(7)
	if err != nil {
		return err
	}
	offRehuff, err := br.ReadBits(7)
	if err != nil {
		return err
	}
	litRescale, err := br.ReadBits(7)
	if err != nil {
		return err
	}
	litRehuff, err := br.ReadBits(7)
	if err != nil {
		return err
	}

	if bufferBits < 1 || bufferBits > 24 || windowBits < 1 {
		return fmt.Errorf("asd: invalid ASD02 stream parameters (windowBits=%d bufferBits=%d)", windowBits, bufferBits)
	}

	bufferSize := 1 << bufferBits
	buffer := make([]byte, bufferSize)
	for i := range buffer {
		buffer[i] = '0'
	}

	litNumCodes := int(windowBits*4 + 252)
	offNumCodes := int(bufferBits * 2)
	if litNumCodes < 256 || offNumCodes < 2 {
		return fmt.Errorf("asd: invalid ASD02 alphabet sizes (lit=%d off=%d)", litNumCodes, offNumCodes)
	}

	litTree := newHuffTree(litNumCodes, int(litRehuff), int(litRescale))
	offTree := newHuffTree(offNumCodes, int(offRehuff), int(offRescale))

	bpos := 0
	for !disp.done() {
		litCode, err := litTree.getCode(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}

		if litCode < 0x100 {
			b := byte(litCode)
			if err := disp.writeByte(b); err != nil {
				return err
			}
			buffer[bpos] = b
			bpos = (bpos + 1) % bufferSize
			continue
		}

		matchLenCode := uint32(litCode)
		if matchLenCode < 0x108 {
			matchLenCode -= 0x100
		} else {
			matchLenCode -= 0x108
			extraBits := int((matchLenCode >> 2) + 1)
			if extraBits > 24 {
				return fmt.Errorf("asd: invalid ASD02 match length extra bits %d", extraBits)
			}
			extra, err := br.ReadBits(extraBits)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			matchLenCode = (1 << ((matchLenCode >> 2) + 3)) + extra + ((matchLenCode & 3) << ((matchLenCode >> 2) + 1))
		}

		offCode, err := offTree.getCode(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}

		var matchOffset uint32
		if offCode < 4 {
			extra, err := br.ReadBits(2)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			matchOffset = extra
		} else {
			extraBits := int((uint32(offCode) - 2) >> 1)
			if extraBits > 24 {
				return fmt.Errorf("asd: invalid ASD02 match offset extra bits %d", extraBits)
			}
			extra, err := br.ReadBits(extraBits)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			matchOffset = (1 << (uint32(offCode) >> 1)) + ((uint32(offCode) & 1) << ((uint32(offCode) - 2) >> 1)) + extra
		}

		matchLen := minHit + int(matchLenCode)
		for l := 0; l <= matchLen; l++ {
			bufIdx := ((bpos-int(matchOffset)-3)%bufferSize + bufferSize) % bufferSize
			c := buffer[bufIdx]
			if err := disp.writeByte(c); err != nil {
				return err
			}
			buffer[bpos] = c
			bpos = (bpos + 1) % bufferSize
			if disp.done() {
				break
			}
		}
	}

	return nil
}

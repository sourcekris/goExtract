package lzhuf

import (
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/ringbuf"
)

// DecodeLH2 decompresses LHA -lh2- (8 KiB sliding-window LZSS with dynamic
// Huffman trees for both literal/length codes and upper position codes).
func DecodeLH2(r io.Reader, w io.Writer, origLen int64) error {
	const (
		winSize   = 8192
		threshold = 3
		nMax      = 286
		n1        = nMax - 1 // 285: escape code + 8-bit extra length
		nChar     = 256 + 60 - threshold + 1
		treeSizeC = nChar * 2
		treeSizeP = 128 * 2
		treeSize  = treeSizeC + treeSizeP
		rootC     = 0
		rootP     = treeSizeC
	)

	var (
		child  [treeSize]int
		parent [treeSize]int
		block  [treeSize]int
		edge   [treeSize]int
		stock  [treeSize]int
		sNode  [treeSize / 2]int
		freq   [treeSize]uint16

		avail     int
		mostP     int
		totalP    uint16
		nextCount int64
	)

	// Initialize dynamic literal/length tree (start_c_dyn).
	for i := 0; i < treeSizeC; i++ {
		stock[i] = i
		block[i] = 0
	}
	j := nMax*2 - 2
	for i := 0; i < nMax; i, j = i+1, j-1 {
		freq[j] = 1
		child[j] = ^i
		sNode[i] = j
		block[j] = 1
	}
	avail = 2
	edge[1] = nMax - 1
	for i := nMax*2 - 2; j >= 0; i, j = i-2, j-1 {
		f := freq[i] + freq[i-1]
		freq[j] = f
		child[j] = i
		parent[i] = j
		parent[i-1] = j
		if f == freq[j+1] {
			block[j] = block[j+1]
			edge[block[j]] = j
		} else {
			b := stock[avail]
			avail++
			block[j] = b
			edge[b] = j
		}
	}

	// Initialize dynamic position tree (start_p_dyn).
	freq[rootP] = 1
	child[rootP] = ^nChar
	sNode[nChar] = rootP
	bRoot := stock[avail]
	avail++
	block[rootP] = bRoot
	edge[bRoot] = rootP
	mostP = rootP
	totalP = 0
	nextCount = 64

	reconst := func(start, end int) {
		jj := start
		for i := start; i < end; i++ {
			if k := child[i]; k < 0 {
				freq[jj] = (freq[i] + 1) / 2
				child[jj] = k
				jj++
			}
			b := block[i]
			if edge[b] == i {
				avail--
				stock[avail] = b
			}
		}
		jj--
		ii := end - 1
		ll := end - 2
		for ii >= start {
			for ii >= ll {
				freq[ii] = freq[jj]
				child[ii] = child[jj]
				ii--
				jj--
			}
			f := freq[ll] + freq[ll+1]
			k := start
			for f < freq[k] {
				k++
			}
			for jj >= k {
				freq[ii] = freq[jj]
				child[ii] = child[jj]
				ii--
				jj--
			}
			freq[ii] = f
			child[ii] = ll + 1
			ii--
			ll -= 2
		}
		var prevF uint16
		curB := 0
		for i := start; i < end; i++ {
			if c := child[i]; c < 0 {
				sNode[^c] = i
			} else {
				parent[c] = i
				parent[c-1] = i
			}
			g := freq[i]
			if g == prevF {
				block[i] = curB
			} else {
				curB = stock[avail]
				avail++
				block[i] = curB
				edge[curB] = i
				prevF = g
			}
		}
	}

	swapInc := func(p int) int {
		b := block[p]
		q := edge[b]
		if q != p {
			rNode := child[p]
			s := child[q]
			child[p] = s
			child[q] = rNode
			if rNode >= 0 {
				parent[rNode] = q
				parent[rNode-1] = q
			} else {
				sNode[^rNode] = q
			}
			if s >= 0 {
				parent[s] = p
				parent[s-1] = p
			} else {
				sNode[^s] = p
			}
			p = q
			edge[b]++
			freq[p]++
			if freq[p] == freq[p-1] {
				block[p] = block[p-1]
			} else {
				nb := stock[avail]
				avail++
				block[p] = nb
				edge[nb] = p
			}
		} else if b == block[p+1] {
			edge[b]++
			freq[p]++
			if freq[p] == freq[p-1] {
				block[p] = block[p-1]
			} else {
				nb := stock[avail]
				avail++
				block[p] = nb
				edge[nb] = p
			}
		} else {
			freq[p]++
			if freq[p] == freq[p-1] {
				avail--
				stock[avail] = b
				block[p] = block[p-1]
			}
		}
		return parent[p]
	}

	updateC := func(p int) {
		if freq[rootC] == 0x8000 {
			reconst(0, nMax*2-1)
		}
		freq[rootC]++
		q := sNode[p]
		for {
			q = swapInc(q)
			if q == rootC {
				break
			}
		}
	}

	updateP := func(p int) {
		if totalP == 0x8000 {
			reconst(rootP, mostP+1)
			totalP = freq[rootP]
			freq[rootP] = 0xffff
		}
		q := sNode[p+nChar]
		for q != rootP {
			q = swapInc(q)
		}
		totalP++
	}

	makeNewNode := func(p int) {
		rn := mostP + 1
		qn := rn + 1
		child[rn] = child[mostP]
		sNode[^child[rn]] = rn
		child[qn] = ^(p + nChar)
		child[mostP] = qn
		freq[rn] = freq[mostP]
		freq[qn] = 0
		block[rn] = block[mostP]
		if mostP == rootP {
			freq[rootP] = 0xffff
			edge[block[rootP]]++
		}
		parent[rn] = mostP
		parent[qn] = mostP
		nb := stock[avail]
		avail++
		block[qn] = nb
		edge[nb] = qn
		sNode[p+nChar] = qn
		mostP = qn
		updateP(p)
	}

	rb := ringbuf.New(winSize, ' ', w, origLen)
	br := bitreader.NewMSB(r)

	for !rb.Done() {
		c := child[rootC]
		for c > 0 {
			bit, err := br.ReadBit()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			c = child[c-int(bit)]
		}
		c = ^c
		if c < 0 || c >= nMax {
			return fmt.Errorf("lzhuf: lh2 symbol %d out of range", c)
		}
		updateC(c)
		if c == n1 {
			ext, err := br.ReadBits(8)
			if err != nil {
				return err
			}
			c += int(ext)
		}

		if c < 256 {
			if err := rb.WriteByte(byte(c)); err != nil {
				return err
			}
			continue
		}

		matchLen := c - (256 - threshold)
		for rb.Written > nextCount {
			makeNewNode(int(nextCount / 64))
			nextCount += 64
			if nextCount >= winSize {
				nextCount = 1 << 60
			}
		}

		pc := child[rootP]
		for pc > 0 {
			bit, err := br.ReadBit()
			if err != nil {
				return err
			}
			pc = child[pc-int(bit)]
		}
		pc = (^pc) - nChar
		if pc < 0 || pc >= 128 {
			return fmt.Errorf("lzhuf: lh2 position symbol %d out of range", pc)
		}
		updateP(pc)

		low, err := br.ReadBits(6)
		if err != nil {
			return err
		}
		dist := (pc << 6) | int(low)
		if err := rb.CopyFromDist(dist+1, matchLen); err != nil {
			return err
		}
	}
	return nil
}

// DecodeLH3 decompresses LHA -lh3- (8 KiB sliding-window LZSS with block-level
// static canonical Huffman trees).
func DecodeLH3(r io.Reader, w io.Writer, origLen int64) error {
	const (
		winSize   = 8192
		threshold = 3
		n1        = 286
		np        = 128 // 8192 / 64
	)

	// Predefined 8 KiB position code-length boundaries from LHa shuf.c ready_made(1).
	fixed8K := []int{2, 0x01, 0x01, 0x03, 0x06, 0x0D, 0x1F, 0x4E, 0}
	buildFixedPTree := func() (*canonicalTree, error) {
		lens := make([]int, np)
		j := fixed8K[0]
		tIdx := 1
		for i := 0; i < np; i++ {
			for fixed8K[tIdx] == i && fixed8K[tIdx] != 0 {
				j++
				tIdx++
			}
			lens[i] = j
		}
		return buildCanonicalTree(lens)
	}

	readTreeC := func(br *bitreader.MSBReader) (*canonicalTree, error) {
		lens := make([]int, n1)
		for i := 0; i < n1; {
			bit, err := br.ReadBit()
			if err != nil {
				return nil, err
			}
			if bit != 0 {
				v, err := br.ReadBits(4)
				if err != nil {
					return nil, err
				}
				lens[i] = int(v) + 1
			}
			i++
			if i == 3 && lens[0] == 1 && lens[1] == 1 && lens[2] == 1 {
				sym, err := br.ReadBits(9)
				if err != nil {
					return nil, err
				}
				return &canonicalTree{single: true, singleVal: int(sym)}, nil
			}
		}
		return buildCanonicalTree(lens)
	}

	readTreeP := func(br *bitreader.MSBReader) (*canonicalTree, error) {
		lens := make([]int, np)
		for i := 0; i < np; {
			v, err := br.ReadBits(4)
			if err != nil {
				return nil, err
			}
			lens[i] = int(v)
			i++
			if i == 3 && lens[0] == 1 && lens[1] == 1 && lens[2] == 1 {
				sym, err := br.ReadBits(7)
				if err != nil {
					return nil, err
				}
				return &canonicalTree{single: true, singleVal: int(sym)}, nil
			}
		}
		return buildCanonicalTree(lens)
	}

	rb := ringbuf.New(winSize, ' ', w, origLen)
	br := bitreader.NewMSB(r)

	for !rb.Done() {
		rawBlk, err := br.ReadBits(16)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		blockSize := int(rawBlk)
		if blockSize == 0 {
			blockSize = 65536
		}

		cTree, err := readTreeC(br)
		if err != nil {
			return err
		}
		hasCustomP, err := br.ReadBit()
		if err != nil {
			return err
		}
		var pTree *canonicalTree
		if hasCustomP != 0 {
			pTree, err = readTreeP(br)
		} else {
			pTree, err = buildFixedPTree()
		}
		if err != nil {
			return err
		}

		for rem := blockSize; rem > 0 && !rb.Done(); rem-- {
			c, err := cTree.decode(br)
			if err != nil {
				return err
			}
			if c == n1-1 {
				ext, err := br.ReadBits(8)
				if err != nil {
					return err
				}
				c += int(ext)
			}
			if c < 256 {
				if err := rb.WriteByte(byte(c)); err != nil {
					return err
				}
				continue
			}

			matchLen := c - (256 - threshold)
			hi, err := pTree.decode(br)
			if err != nil {
				return err
			}
			lo, err := br.ReadBits(6)
			if err != nil {
				return err
			}
			dist := (hi << 6) | int(lo)
			if err := rb.CopyFromDist(dist+1, matchLen); err != nil {
				return err
			}
		}
	}
	return nil
}

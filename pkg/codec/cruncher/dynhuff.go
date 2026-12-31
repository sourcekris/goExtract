package cruncher

// DynamicHuffman implements temisu/ancient's DynamicHuffmanDecoder adaptive
// Huffman tree (used by Amiga DMS DEEP mode and XPK LHLB/SHRX codecs).
type DynamicHuffman struct {
	maxCount     uint32
	initialCount uint32
	count        uint32
	nodes        []dynNode
	codeMap      []uint32
}

type dynNode struct {
	frequency uint32
	index     uint32
	parent    uint32
	leftLeaf  uint32
	rightLeaf uint32
}

// NewDynamicHuffman constructs a dynamic Huffman tree with capacity maxCount
// and initialCount active leaves (pass initialCount == maxCount for full trees).
func NewDynamicHuffman(maxCount, initialCount uint32) (*DynamicHuffman, error) {
	if initialCount > maxCount || maxCount == 0 {
		return nil, ErrDecompress
	}
	d := &DynamicHuffman{
		maxCount:     maxCount,
		initialCount: initialCount,
		nodes:        make([]dynNode, maxCount*2-1),
		codeMap:      make([]uint32, maxCount*2-1),
	}
	d.Reset()
	return d, nil
}

// Reset re-initializes all active leaf frequencies to 1.
func (d *DynamicHuffman) Reset() {
	d.count = d.initialCount
	if d.count == 0 {
		return
	}
	mc := d.maxCount
	for i := uint32(0); i < d.count; i++ {
		idx := i + (mc-d.count)*2
		d.nodes[i] = dynNode{
			frequency: 1,
			index:     idx,
			parent:    mc*2 - d.count + (i >> 1),
		}
		d.codeMap[idx] = i
	}
	for i, j := mc*2-d.count, uint32(0); i < mc*2-1; i, j = i+1, j+2 {
		l := j
		if j >= d.count {
			l = j + (mc-d.count)*2
		}
		r := j + 1
		if j+1 >= d.count {
			r = j + 1 + (mc-d.count)*2
		}
		d.nodes[i] = dynNode{
			frequency: d.nodes[l].frequency + d.nodes[r].frequency,
			index:     i,
			parent:    mc + (i >> 1),
			leftLeaf:  l,
			rightLeaf: r,
		}
		d.codeMap[i] = i
	}
}

// MaxFrequency returns the current root frequency.
func (d *DynamicHuffman) MaxFrequency() uint32 {
	return d.nodes[d.maxCount*2-2].frequency
}

// Decode reads bits via readBit until reaching a leaf symbol (< maxCount).
func (d *DynamicHuffman) Decode(readBit func() (uint32, error)) (uint32, error) {
	if d.count == 0 {
		return 0, ErrDecompress
	}
	if d.count == 1 {
		return 0, nil
	}
	code := d.maxCount*2 - 2
	for code >= d.maxCount {
		b, err := readBit()
		if err != nil {
			return 0, err
		}
		if b != 0 {
			code = d.nodes[code].rightLeaf
		} else {
			code = d.nodes[code].leftLeaf
		}
	}
	return code, nil
}

// Update increments the frequency of code and rebalances sibling order.
func (d *DynamicHuffman) Update(code uint32) error {
	if code >= d.count {
		return ErrDecompress
	}
	if d.count == 1 {
		d.nodes[0].frequency = 1
		return nil
	}
	root := d.maxCount*2 - 2
	for code != root {
		d.nodes[code].frequency++
		index := d.nodes[code].index
		destIndex := index
		freq := d.nodes[code].frequency
		for destIndex != root && freq > d.nodes[d.codeMap[destIndex+1]].frequency {
			destIndex++
		}
		if index != destIndex {
			destCode := d.codeMap[destIndex]
			d.nodes[code].index, d.nodes[destCode].index = d.nodes[destCode].index, d.nodes[code].index
			d.codeMap[index], d.codeMap[destIndex] = d.codeMap[destIndex], d.codeMap[index]

			p1 := &d.nodes[d.nodes[code].parent]
			var leaf1 *uint32
			if p1.leftLeaf == code {
				leaf1 = &p1.leftLeaf
			} else {
				leaf1 = &p1.rightLeaf
			}
			p2 := &d.nodes[d.nodes[destCode].parent]
			var leaf2 *uint32
			if p2.leftLeaf == destCode {
				leaf2 = &p2.leftLeaf
			} else {
				leaf2 = &p2.rightLeaf
			}
			*leaf1, *leaf2 = *leaf2, *leaf1
			d.nodes[code].parent, d.nodes[destCode].parent = d.nodes[destCode].parent, d.nodes[code].parent
		}
		code = d.nodes[code].parent
	}
	d.nodes[code].frequency++
	return nil
}

// Halve halves all leaf frequencies (rounding up) and rebuilds internal nodes.
func (d *DynamicHuffman) Halve() {
	if d.count == 0 {
		return
	}
	if d.count == 1 {
		d.nodes[0].frequency = (d.nodes[0].frequency + 1) >> 1
		return
	}
	mc := d.maxCount
	start := (mc - d.count) * 2
	for i, j := start, start; i < mc*2-1 && j < mc*2-d.count; i++ {
		if d.codeMap[i] < mc {
			d.nodes[d.codeMap[i]].index = j
			j++
		}
	}
	for i := uint32(0); i < d.count; i++ {
		d.nodes[i].frequency = (d.nodes[i].frequency + 1) >> 1
		d.nodes[i].parent = mc + (d.nodes[i].index >> 1)
		d.codeMap[d.nodes[i].index] = i
	}
	for i, j := mc*2-d.count, start; i < mc*2-1; i, j = i+1, j+2 {
		l := d.codeMap[j]
		r := d.codeMap[j+1]
		freq := d.nodes[l].frequency + d.nodes[r].frequency
		d.nodes[i] = dynNode{
			frequency: freq,
			index:     i,
			parent:    mc + (i >> 1),
			leftLeaf:  l,
			rightLeaf: r,
		}
		d.codeMap[i] = i
		for k := i; k > 0 && freq < d.nodes[d.codeMap[k-1]].frequency; k-- {
			c1 := d.codeMap[k]
			c2 := d.codeMap[k-1]
			d.nodes[c1].index, d.nodes[c2].index = d.nodes[c2].index, d.nodes[c1].index
			d.nodes[c1].parent, d.nodes[c2].parent = d.nodes[c2].parent, d.nodes[c1].parent
			d.codeMap[k], d.codeMap[k-1] = c2, c1
		}
	}
}

// AddCode appends a new symbol (used by LH2 / dynamic Huffman growth).
func (d *DynamicHuffman) AddCode() error {
	if d.count >= d.maxCount {
		return ErrDecompress
	}
	mc := d.maxCount
	newIndex := (mc - d.count - 1) * 2
	if d.count == 0 {
		d.nodes[0] = dynNode{
			frequency: 0,
			index:     newIndex - 1,
			parent:    mc*2 - 2,
		}
		d.codeMap[newIndex-1] = 0
		d.count++
		return nil
	}
	d.nodes[d.count] = dynNode{
		frequency: 0,
		index:     newIndex,
		parent:    mc*2 - d.count - 1,
	}
	d.codeMap[newIndex] = d.count

	insertIndex := newIndex + 2
	insertNode := mc*2 - d.count - 1
	var repNode, parentNode uint32
	if d.count > 1 {
		d.codeMap[insertIndex-1] = d.codeMap[insertIndex]
		d.nodes[d.codeMap[insertIndex-1]].index--

		repNode = d.codeMap[(mc-d.count)*2]
		parentNode = d.nodes[repNode].parent
		if d.nodes[parentNode].leftLeaf == repNode {
			d.nodes[parentNode].leftLeaf = insertNode
		} else {
			d.nodes[parentNode].rightLeaf = insertNode
		}
		d.nodes[repNode].parent = insertNode
	} else {
		repNode = 0
		parentNode = mc*2 - 1
	}

	d.nodes[insertNode] = dynNode{
		frequency: d.nodes[repNode].frequency,
		index:     insertIndex,
		parent:    parentNode,
		leftLeaf:  d.count,
		rightLeaf: repNode,
	}
	d.codeMap[insertIndex] = insertNode

	if d.count > 1 {
		p := &d.nodes[parentNode]
		if d.nodes[p.leftLeaf].index > d.nodes[p.rightLeaf].index {
			p.leftLeaf, p.rightLeaf = p.rightLeaf, p.leftLeaf
		}
	}
	d.count++
	return nil
}

package kgb

// Lazy-paged storage primitives keep PAQ6v2 100% bit-exact at all compression
// levels (0..9, including -9's 1.6 GB virtual tables) while allocating only
// pages actually touched during decoding.

const (
	bytePageShift = 16 // 64 KiB pages for Ch rotating buffer
	bytePageSize  = 1 << bytePageShift
	bytePageMask  = bytePageSize - 1

	u32PageShift = 12 // 4096 uint32s (16 KiB) per page for MatchModel ptr
	u32PageSize  = 1 << u32PageShift
	u32PageMask  = u32PageSize - 1

	cm1PageShift = 12 // 4096 entries (8 KiB) per page for CounterMap1
	cm1PageSize  = 1 << cm1PageShift
	cm1PageMask  = cm1PageSize - 1

	htPageShift = 10 // 1024 HashElements (16 KiB = 256 4-way buckets) per page
	htPageSize  = 1 << htPageShift
	htPageMask  = htPageSize - 1
)

type pagedBytes struct {
	pages []*[bytePageSize]byte
}

func newPagedBytes(size uint32) pagedBytes {
	nPages := (size + bytePageSize - 1) >> bytePageShift
	if nPages == 0 {
		nPages = 1
	}
	return pagedBytes{pages: make([]*[bytePageSize]byte, nPages)}
}

func (p *pagedBytes) get(idx uint32) byte {
	pg := p.pages[idx>>bytePageShift]
	if pg == nil {
		return 0
	}
	return pg[idx&bytePageMask]
}

func (p *pagedBytes) set(idx uint32, v byte) {
	pi := idx >> bytePageShift
	pg := p.pages[pi]
	if pg == nil {
		pg = new([bytePageSize]byte)
		p.pages[pi] = pg
	}
	pg[idx&bytePageMask] = v
}

type pagedUint32 struct {
	pages []*[u32PageSize]uint32
}

func newPagedUint32(size uint32) pagedUint32 {
	nPages := (size + u32PageSize - 1) >> u32PageShift
	if nPages == 0 {
		nPages = 1
	}
	return pagedUint32{pages: make([]*[u32PageSize]uint32, nPages)}
}

func (p *pagedUint32) get(idx uint32) uint32 {
	pg := p.pages[idx>>u32PageShift]
	if pg == nil {
		return 0
	}
	return pg[idx&u32PageMask]
}

func (p *pagedUint32) set(idx uint32, v uint32) {
	pi := idx >> u32PageShift
	pg := p.pages[pi]
	if pg == nil {
		pg = new([u32PageSize]uint32)
		p.pages[pi] = pg
	}
	pg[idx&u32PageMask] = v
}

type cm1Entry struct {
	c uint8
	n uint8
}

type pagedCM1 struct {
	pages []*[cm1PageSize]cm1Entry
}

func newPagedCM1(size uint32) pagedCM1 {
	nPages := (size + cm1PageSize - 1) >> cm1PageShift
	if nPages == 0 {
		nPages = 1
	}
	return pagedCM1{pages: make([]*[cm1PageSize]cm1Entry, nPages)}
}

func (p *pagedCM1) get(idx uint32) cm1Entry {
	pg := p.pages[idx>>cm1PageShift]
	if pg == nil {
		return cm1Entry{}
	}
	return pg[idx&cm1PageMask]
}

func (p *pagedCM1) getPtr(idx uint32) *cm1Entry {
	pi := idx >> cm1PageShift
	pg := p.pages[pi]
	if pg == nil {
		pg = new([cm1PageSize]cm1Entry)
		p.pages[pi] = pg
	}
	return &pg[idx&cm1PageMask]
}

type hashElement struct {
	checksum uint8
	c        [15]counter
}

// hashTablePAQ implements PAQ6v2's 4-way LRU/priority-evicting nibble hash table
// backed by lazy 16 KiB pages (256 buckets per page).
type hashTablePAQ struct {
	nBits uint32
	pages []*[htPageSize]hashElement
	cur   *hashElement
}

func newHashTablePAQ(n int) hashTablePAQ {
	if n <= 4 {
		return hashTablePAQ{nBits: 1}
	}
	nBits := uint32(n - 4)
	numElems := uint32(1) << nBits
	nPages := (numElems + htPageSize - 1) >> htPageShift
	if nPages == 0 {
		nPages = 1
	}
	pages := make([]*[htPageSize]hashElement, nPages)
	pages[0] = new([htPageSize]hashElement)
	return hashTablePAQ{
		nBits: nBits,
		pages: pages,
		cur:   &pages[0][0],
	}
}

func (ht *hashTablePAQ) set(h uint32) {
	checksum := uint8((h >> 24) ^ h)
	lo := (h >> (32 - ht.nBits)) &^ 3

	pi := lo >> htPageShift
	pg := ht.pages[pi]
	if pg == nil {
		pg = new([htPageSize]hashElement)
		ht.pages[pi] = pg
	}
	base := lo & htPageMask
	bucket := pg[base : base+4]

	found := -1
	for i := 0; i < 4; i++ {
		if bucket[i].checksum == checksum {
			found = i
			break
		}
		if bucket[i].c[0].priority() == 0 {
			bucket[i].checksum = checksum
			found = i
			break
		}
	}

	if found == -1 {
		// Evict lower-priority of the two oldest entries (index 2 or 3).
		if bucket[2].c[0].priority() < bucket[3].c[0].priority() {
			bucket[2] = bucket[1]
			bucket[1] = bucket[0]
		} else {
			bucket[3] = bucket[2]
			bucket[2] = bucket[1]
			bucket[1] = bucket[0]
		}
		bucket[0] = hashElement{checksum: checksum}
	} else if found != 0 {
		he := bucket[found]
		for j := found; j > 0; j-- {
			bucket[j] = bucket[j-1]
		}
		bucket[0] = he
	}

	ht.cur = &bucket[0]
}

func (ht *hashTablePAQ) get(c uint32) *counter {
	return &ht.cur.c[c-1]
}

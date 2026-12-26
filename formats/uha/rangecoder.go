package uha

const (
	uhaRCTop  uint32 = 0x01000000
	uhaRCInit uint32 = 0xFFFFFFFF
)

type uhaRC struct {
	data      []byte
	pos       int
	exhausted bool
	code      uint32
	rng       uint32
	corrupt   bool
}

func (rc *uhaRC) init(data []byte) {
	rc.data = data
	rc.pos = 0
	rc.exhausted = false
	rc.code = 0
	rc.rng = uhaRCInit
	rc.corrupt = false
	for i := 0; i < 5; i++ {
		rc.code = (rc.code << 8) | uint32(rc.readByte())
	}
	if rc.exhausted {
		rc.corrupt = true
	}
}

func (rc *uhaRC) readByte() byte {
	if rc.pos < len(rc.data) {
		b := rc.data[rc.pos]
		rc.pos++
		return b
	}
	rc.exhausted = true
	return 0
}

func (rc *uhaRC) normalize() {
	for rc.rng < uhaRCTop {
		rc.code = (rc.code << 8) | uint32(rc.readByte())
		rc.rng <<= 8
	}
}

func (rc *uhaRC) threshold(total uint32) uint32 {
	if total == 0 {
		rc.corrupt = true
		return 0
	}
	rc.rng /= total
	if rc.rng == 0 {
		rc.corrupt = true
		return 0
	}
	r := rc.code / rc.rng
	if r >= total {
		rc.corrupt = true
		r = total - 1
	}
	return r
}

func (rc *uhaRC) fixed12() uint32 {
	rc.rng >>= 12
	if rc.rng == 0 {
		rc.corrupt = true
		return 0
	}
	r := rc.code / rc.rng
	if r >= 4096 {
		rc.corrupt = true
		r = 4095
	}
	return r
}

func (rc *uhaRC) remove(low, high uint32) {
	if high <= low {
		rc.corrupt = true
		return
	}
	rc.code -= rc.rng * low
	rc.rng *= high - low
	rc.normalize()
}

func (rc *uhaRC) uniform(total uint32) uint32 {
	if total == 0 {
		rc.corrupt = true
		return 0
	}
	t := rc.threshold(total)
	rc.remove(t, t+1)
	return t
}

func (rc *uhaRC) decodeBit12(split uint32) int {
	r := rc.rng >> 12
	if r == 0 || split == 0 || split >= 4096 || rc.code >= (r<<12) {
		t := rc.fixed12()
		if t < split {
			rc.remove(0, split)
			return 0
		}
		rc.remove(split, 4096)
		return 1
	}
	bound := r * split
	if rc.code < bound {
		rc.rng = bound
		rc.normalize()
		return 0
	}
	rc.code -= bound
	rc.rng = r * (4096 - split)
	rc.normalize()
	return 1
}

func (rc *uhaRC) decodeBinary(split, total uint32) int {
	if total == 0 || split == 0 || split >= total {
		t := rc.threshold(total)
		if t < split {
			rc.remove(0, split)
			return 0
		}
		rc.remove(split, total)
		return 1
	}
	r := rc.rng / total
	if r == 0 || uint64(rc.code) >= uint64(r)*uint64(total) {
		t := rc.threshold(total)
		if t < split {
			rc.remove(0, split)
			return 0
		}
		rc.remove(split, total)
		return 1
	}
	rc.rng = r
	bound := r * split
	if rc.code < bound {
		rc.rng = bound
		rc.normalize()
		return 0
	}
	rc.code -= bound
	rc.rng = r * (total - split)
	rc.normalize()
	return 1
}

func (rc *uhaRC) bit12Shift(prob *uint16, shift uint) int {
	if rc.corrupt {
		return 0
	}
	if shift < 1 {
		shift = 1
	} else if shift > 12 {
		shift = 12
	}
	r := rc.rng >> 12
	p := uint32(*prob)
	if r == 0 {
		rc.rng = 0
		rc.corrupt = true
		return 0
	}
	if rc.code >= (r << 12) {
		rc.rng = r
		rc.corrupt = true
		if 4095 < p {
			rc.rng *= p
			*prob = uint16(p + ((4096 - p) >> shift))
			rc.normalize()
			return 0
		}
		rc.code -= rc.rng * p
		rc.rng *= 4096 - p
		*prob = uint16(p - (p >> shift))
		rc.normalize()
		return 1
	}
	bound := r * p
	if rc.code < bound {
		rc.rng = bound
		*prob = uint16(p + ((4096 - p) >> shift))
		rc.normalize()
		return 0
	}
	rc.code -= bound
	rc.rng = r * (4096 - p)
	*prob = uint16(p - (p >> shift))
	rc.normalize()
	return 1
}

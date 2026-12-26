package uha

import "errors"

func uhaRLEDecode(in, out []byte) error {
	if len(out) == 0 {
		return nil
	}
	var bl byte = 0xED
	ip, op := 0, 0
	for ip < len(in) && op < len(out) {
		b := in[ip]
		ip++
		escB := bl
		escTag := bl + 1
		if b == escTag {
			if ip >= len(in) {
				return errors.New("uha: truncated RLE stream")
			}
			c := in[ip]
			ip++
			switch c {
			case 0x00:
				out[op] = escB
				op++
				bl -= 0x40
			case 0x01:
				out[op] = escTag
				op++
				bl -= 0x40
			case 0x02:
				if op+2 > len(out) {
					return errors.New("uha: RLE output overflow")
				}
				out[op], out[op+1] = escB, escB
				op += 2
				bl -= 0x40
			case 0x03:
				if op+2 > len(out) {
					return errors.New("uha: RLE output overflow")
				}
				out[op], out[op+1] = escTag, escTag
				op += 2
				bl -= 0x40
			case 0xFF:
				if ip+3 > len(in) {
					return errors.New("uha: truncated RLE long run")
				}
				cnt := int(in[ip]) | (int(in[ip+1]) << 8)
				val := in[ip+2]
				ip += 3
				if op+cnt > len(out) {
					return errors.New("uha: RLE long run overflow")
				}
				for i := 0; i < cnt; i++ {
					out[op+i] = val
				}
				op += cnt
			default:
				if ip >= len(in) {
					return errors.New("uha: truncated RLE run value")
				}
				val := in[ip]
				ip++
				cnt := int(c)
				if op+cnt > len(out) {
					return errors.New("uha: RLE run overflow")
				}
				for i := 0; i < cnt; i++ {
					out[op+i] = val
				}
				op += cnt
			}
		} else if b == escB {
			if ip >= len(in) {
				return errors.New("uha: truncated RLE triple")
			}
			val := in[ip]
			ip++
			if op+3 > len(out) {
				return errors.New("uha: RLE triple overflow")
			}
			out[op], out[op+1], out[op+2] = val, val, val
			op += 3
		} else {
			out[op] = b
			op++
		}
	}
	if op != len(out) {
		return errors.New("uha: truncated RLE output")
	}
	return nil
}

type lz78Node struct {
	w0 uint16
	w2 uint16
	ch byte
}

func lz78Prune(tree []lz78Node, b uint32, pM *uint32) {
	m := *pM
	if m > 0 {
		for v0 := m - 1; v0 >= 0x102; v0-- {
			parent := uint32(tree[v0].w2)
			if parent < b && tree[parent].w0 == 0x100 {
				tree[parent].w0 = 0
			}
			if tree[v0].w0 == 0x100 {
				tree[v0].w0 = 0
				if v0 < m {
					m = v0
				}
			} else {
				if tree[v0].w0 == 0 {
					tree[v0].w0 = 0x100
				}
				if parent < b {
					if tree[parent].w0 == 0 {
						tree[parent].w0 = 0x100
					}
					tmp := tree[parent].w0
					tree[v0].w2 = tmp
					tree[parent].w0 = uint16(v0)
				}
			}
		}
	}
	for i := uint32(0); i < 0x102; i++ {
		if tree[i].w0 == 0 {
			tree[i].w0 = 0x100
		}
	}
	for i := uint32(0); i < m && i < b && m <= b; i++ {
		cc := uint32(tree[i].w0)
		if cc != 0x100 && cc > m && cc < b && m < b {
			tree[m] = tree[cc]
			tree[i].w0 = uint16(m)
			tree[cc].w0 = 0
			for {
				m++
				if m >= b || tree[m].w0 == 0 {
					break
				}
			}
		}
		cc = uint32(tree[i].w2)
		if cc != 0x100 && cc > m && cc < b && m < b {
			tree[m] = tree[cc]
			tree[i].w2 = uint16(m)
			tree[cc].w0 = 0
			for {
				m++
				if m >= b || tree[m].w0 == 0 {
					break
				}
			}
		}
	}
	for res := uint32(0); res < m; res++ {
		cur := uint32(tree[res].w0)
		tree[res].w0 = 0x100
		for guard := uint32(0); cur != 0x100 && cur < b && guard <= b+16; guard++ {
			nxt := uint32(tree[cur].w2)
			tree[cur].w2 = uint16(res)
			cur = nxt
		}
	}
	*pM = m
}

func uhaLZ78Decode(in []byte, order byte, usize uint32, out []byte) error {
	if uint32(len(out)) < usize {
		return errors.New("uha: lz78 output buffer too small")
	}
	if usize == 0 {
		return nil
	}
	if order < uhaOrderLZ78Min || order > uhaOrderLZ78Max {
		return errors.New("uha: invalid lz78 order")
	}

	b := uint32(1) << (uint(order) + 8)
	tree := make([]lz78Node, b)
	tmp := make([]byte, b)

	reset := func() (nextFree, prev, flag, bits uint32) {
		for i := uint32(0); i < 0x102; i++ {
			tree[i] = lz78Node{w0: 0x100, w2: 0x100, ch: byte(i)}
		}
		return 0x101, 0x100, 0, 9
	}
	nextFree, prev, flag, bits := reset()

	ip := 0
	var bitbuf uint32
	var bitcnt uint32
	readBits := func(n uint32) (uint32, bool) {
		if n == 0 {
			return 0, true
		}
		for n > bitcnt {
			if ip >= len(in) {
				return 0, false
			}
			bitbuf = (bitbuf << 8) | uint32(in[ip])
			ip++
			bitcnt += 8
		}
		bitcnt -= n
		var mask uint32
		if n >= 32 {
			mask = 0xFFFFFFFF
		} else {
			mask = (1 << n) - 1
		}
		return (bitbuf >> bitcnt) & mask, true
	}

	op := uint32(0)
	for op < usize {
		ncode := uint32(1) << bits
		var code uint32
		if flag != 0 && bits != 9 {
			bit, ok := readBits(1)
			if !ok {
				return errors.New("uha: truncated lz78 stream")
			}
			if bit != 0 {
				v, ok := readBits(bits - 1)
				if !ok {
					return errors.New("uha: truncated lz78 stream")
				}
				thresh := ncode - (nextFree + 1)
				if v+1 >= thresh {
					flip, ok := readBits(1)
					if !ok {
						return errors.New("uha: truncated lz78 stream")
					}
					if flip != 0 {
						v = (ncode - 1) - v
					}
				}
				flag >>= 1
				code = v + 256
			} else {
				v, ok := readBits(8)
				if !ok {
					return errors.New("uha: truncated lz78 stream")
				}
				code = v
				flag += 15
			}
		} else {
			v, ok := readBits(bits - 1)
			if !ok {
				return errors.New("uha: truncated lz78 stream")
			}
			thresh := ncode - (nextFree + 1)
			if v+1 >= thresh {
				flip, ok := readBits(1)
				if !ok {
					return errors.New("uha: truncated lz78 stream")
				}
				if flip != 0 {
					v = (ncode - 1) - v
				}
			}
			if v < 0x100 && bits != 9 {
				flag = 1
			}
			code = v
		}

		if code > nextFree {
			continue
		}
		if code == 0x100 {
			nextFree, prev, flag, bits = reset()
			continue
		}
		if code == 0x101 {
			var rlen uint32
			b1, ok := readBits(1)
			if !ok {
				return errors.New("uha: truncated lz78 RLE")
			}
			if b1 != 0 {
				v, ok := readBits(8)
				if !ok {
					return errors.New("uha: truncated lz78 RLE")
				}
				rlen = v
			} else {
				b2, ok := readBits(1)
				if !ok {
					return errors.New("uha: truncated lz78 RLE")
				}
				if b2 != 0 {
					v, ok := readBits(12)
					if !ok {
						return errors.New("uha: truncated lz78 RLE")
					}
					rlen = v + 0x100
				} else {
					b3, ok := readBits(1)
					if !ok {
						return errors.New("uha: truncated lz78 RLE")
					}
					if b3 != 0 {
						v, ok := readBits(16)
						if !ok {
							return errors.New("uha: truncated lz78 RLE")
						}
						rlen = v + 0x1100
					} else {
						lo, ok1 := readBits(16)
						hi, ok2 := readBits(16)
						if !ok1 || !ok2 {
							return errors.New("uha: truncated lz78 RLE")
						}
						rlen = lo + (hi << 16) + 0x1100
					}
				}
			}
			rlen += 0x100
			bval, ok := readBits(8)
			if !ok {
				return errors.New("uha: truncated lz78 RLE value")
			}
			for i := uint32(0); i < rlen && op < usize; i++ {
				out[op] = byte(bval)
				op++
			}
			continue
		}

		direct := code < nextFree || prev == 0x100
		sym := code
		if !direct {
			sym = prev
		}

		off := b
		cur := sym
		for cur < b && tree[cur].w2 != 0x100 {
			if off == 0 {
				return errors.New("uha: corrupt lz78 dictionary chain")
			}
			off--
			tmp[off] = tree[cur].ch
			cur = uint32(tree[cur].w2)
		}
		if cur >= b {
			return errors.New("uha: corrupt lz78 node")
		}
		rootb := tree[cur].ch
		if off == b {
			if op < usize {
				out[op] = rootb
				op++
			}
		} else {
			if off == 0 {
				return errors.New("uha: corrupt lz78 stack")
			}
			off--
			tmp[off] = rootb
			n := copy(out[op:usize], tmp[off:b])
			op += uint32(n)
		}
		if !direct && op < usize {
			out[op] = rootb
			op++
		}
		if prev != 0x100 && nextFree < b {
			tree[nextFree] = lz78Node{w0: 0x100, w2: uint16(prev), ch: rootb}
		}
		nextFree++
		if (uint32(1) << bits) == nextFree {
			bits++
		}
		prev = code
		if nextFree == b {
			lz78Prune(tree, b, &nextFree)
			for bits > 1 && (uint32(1)<<(bits-1)) >= nextFree {
				bits--
			}
			prev = 0x100
			if nextFree > 0 {
				nextFree--
			}
		}
	}
	return nil
}

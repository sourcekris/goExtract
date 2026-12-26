package uha

import "encoding/binary"

func sext16(w uint16) int32 {
	if (w & 0x8000) != 0 {
		return int32(w) - 0x10000
	}
	return int32(w)
}

func uhaApplyExeFilter(buf []byte, limit, start uint32, ppmByteSwap bool) {
	if len(buf) <= 15 {
		return
	}
	var tbl [128]uint16
	for k := 0; k < 128; k++ {
		tbl[k] = uint16(k)
	}
	lim := int64(limit)
	n := int64(len(buf)) - 15
	i := int64(start)
	for i < n {
		if buf[i] != 0xE8 && buf[i] != 0xE9 {
			i++
			continue
		}
		ecx := int(i + 1)
		eax := binary.LittleEndian.Uint32(buf[ecx : ecx+4])
		if eax == 0 {
			i += 4
			continue
		}
		skip := int64(4)
		if ppmByteSwap {
			swapped := (eax & 0xFF00FF00) | ((eax >> 16) & 0xFF) | ((eax << 16) & 0xFF0000)
			if (int64(int32(eax)) >= -i && int64(int32(eax)) < lim) ||
				(int64(int32(swapped)) >= -i && int64(int32(swapped)) < lim) {
				eax = swapped
				binary.LittleEndian.PutUint32(buf[ecx:ecx+4], eax)
				skip = 5
			}
		}
		se := int32(eax)
		if se > 0 && int64(eax) < lim {
			if int64(eax) == i {
				eax = 0
			}
			eax = uint32(int64(eax) - i)
			binary.LittleEndian.PutUint32(buf[ecx:ecx+4], eax)
			i += 5
			continue
		}
		if se < 0 && int64(se) >= -i {
			binary.LittleEndian.PutUint32(buf[ecx:ecx+4], uint32(int64(eax)+lim))
			i += 5
			continue
		}
		hi := binary.LittleEndian.Uint16(buf[ecx+2 : ecx+4])
		if hi == 0 || hi == uint16((limit-1)>>16) || hi == uint16(uint64(-i)>>16) {
			i += skip
			continue
		}
		lo := binary.LittleEndian.Uint16(buf[ecx : ecx+2])
		if (uint32(lo) + 0xFFFF8000) < 0x80 {
			idx := int(lo) - 0x8000
			tv := tbl[idx]
			binary.LittleEndian.PutUint16(buf[ecx:ecx+2], uint16((int64(sext16(tv))-i)&0xFFFF))
			if idx != 0 {
				for k := idx; k >= 1; k-- {
					tbl[k] = tbl[k-1]
				}
				tbl[0] = tv
			}
			i += skip
			continue
		}
		key := uint16((int64(lo) + i) & 0xFFFF)
		for steps := 0; steps < 256; steps++ {
			found := -1
			for al := 0; al < 0x80; al++ {
				if tbl[al] == key {
					found = al
					break
				}
			}
			if found >= 0 {
				v := uint16(0x8000 | found)
				binary.LittleEndian.PutUint16(buf[ecx:ecx+2], v)
				key = uint16((int64(v) + i) & 0xFFFF)
				continue
			}
			if sext16(key) < sext16(0x8080) {
				break
			}
			for k := 0x7F; k >= 1; k-- {
				tbl[k] = tbl[k-1]
			}
			tbl[0] = key
			break
		}
		i += skip
	}
}

func uhaClassifyExe(buf []byte) (matched bool, mode int, startOfs uint32) {
	usize := uint32(len(buf))
	if usize < 2 {
		return false, 0, 0
	}
	w0 := binary.LittleEndian.Uint16(buf[0:2])
	var d0 uint32
	if usize >= 4 {
		d0 = binary.LittleEndian.Uint32(buf[0:4])
	}
	if w0 == 0x5A4D || w0 == 0x4D5A || w0 == 0x514D {
		if usize < 8 {
			return true, 0, 0
		}
		word67 := uint32(binary.LittleEndian.Uint16(buf[6:8]))
		if word67 < 0x10 || word67 > 0x2000 {
			return true, 0, 8
		}
		var word18 uint32
		if usize >= 0x1A {
			word18 = uint32(binary.LittleEndian.Uint16(buf[0x18:0x1A]))
		}
		if word18 >= 0x1C && uint64(word18)+uint64(word67)*4 < uint64(usize) {
			return true, 1, 0x1A
		}
		return true, 0, 0x1A
	}
	if d0 == 0x464C457F {
		if usize > 0x13 && buf[0x12] == 3 && buf[0x13] == 0 {
			return true, 0, 0x14
		}
		return false, 0, 0
	}
	if d0 == 0x564F4246 {
		return true, 0, 0
	}
	return false, 0, 0
}

func uhaRestoreFilter(buf []byte, ppmByteSwap bool) bool {
	if len(buf) < 1024 {
		return false
	}
	matched, mode, startOfs := uhaClassifyExe(buf)
	if !matched {
		return false
	}
	usize := uint32(len(buf))
	if mode == 1 {
		relocOfs := uint32(binary.LittleEndian.Uint16(buf[0x18:0x1A]))
		relocSize := uint32(binary.LittleEndian.Uint16(buf[6:8])) * 4
		if uint64(relocOfs)+uint64(relocSize) > uint64(usize)-15 {
			return true
		}
		relocations := make([]byte, relocSize)
		j := relocOfs
		for plane := uint32(0); plane < 4; plane++ {
			for i := plane; i < relocSize; i += 4 {
				relocations[i] = buf[j]
				j++
			}
		}
		for i := uint32(4); i < relocSize; i += 2 {
			v := uint32(relocations[i]) | (uint32(relocations[i+1]) << 8)
			v += uint32(relocations[i-4]) | (uint32(relocations[i-3]) << 8)
			relocations[i] = byte(v)
			relocations[i+1] = byte(v >> 8)
		}
		copy(buf[relocOfs:relocOfs+relocSize], relocations)
		startOfs = relocOfs + relocSize
	}
	uhaApplyExeFilter(buf, usize, startOfs, ppmByteSwap)
	return true
}

func uhaDetectMMStride(buf []byte) int {
	if len(buf) < 1024 {
		return 0
	}
	headers := [3][36]byte{
		{
			0x42, 0x4D, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F,
			0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x3F, 0x3F,
		},
		{
			0x52, 0x49, 0x46, 0x46, 0x3F, 0x3F, 0x3F, 0x3F, 0x57, 0x41, 0x56, 0x45, 0x66, 0x6D, 0x74, 0x20,
			0x3F, 0x3F, 0x3F, 0x3F, 0x01, 0x00, 0x3F, 0x00, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F,
			0x3F, 0x3F, 0x3F, 0x00,
		},
		{
			0x43, 0x72, 0x65, 0x61, 0x74, 0x69, 0x76, 0x65, 0x20, 0x56, 0x6F, 0x69, 0x63, 0x65, 0x20, 0x46,
			0x69, 0x6C, 0x65, 0x1A, 0x1A, 0x00, 0x0A, 0x01, 0x29, 0x11, 0x01, 0x3F, 0x3F, 0x3F, 0x3F, 0x00,
			0x3F, 0x3F, 0x3F, 0x3F,
		},
	}
	kind := -1
	for j := 0; j < 3; j++ {
		ok := true
		for i := 0; i < 36; i++ {
			if headers[j][i] != 0x3F && headers[j][i] != buf[i] {
				ok = false
				break
			}
		}
		if ok {
			kind = j
		}
	}
	switch kind {
	case 0:
		return 3
	case 1:
		stride := int(buf[22])
		if stride != 1 && stride != 2 {
			return 0
		}
		if buf[34] == 16 {
			stride *= 2
		} else if buf[34] != 8 {
			return 0
		}
		return stride
	case 2:
		return 1
	default:
		return 0
	}
}

func uhaRestoreMultimedia(buf []byte) {
	stride := uhaDetectMMStride(buf)
	if stride <= 0 {
		return
	}
	var dir [4]bool
	var history uint32
	shift := uint(stride*8 - 8)
	for i := 36; i < len(buf); i++ {
		phase := i % stride
		raw := buf[i]
		delta := raw
		if dir[phase] {
			delta = byte(-int(raw))
		}
		if raw >= 0x80 {
			dir[phase] = !dir[phase]
		}
		buf[i] = delta + byte((history>>shift)&0xFF)
		history = (history << 8) | uint32(buf[i])
	}
}

func uhaRestoreFax(buf []byte) {
	if len(buf) != 513216 {
		return
	}
	tmp := make([]byte, 513216)
	o := 0
	for r := uint32(0); r < 2376; r++ {
		mask := byte(1 << (7 - (r & 7)))
		base := (r >> 3) * 1728
		for x := uint32(0); x < 1728; x += 8 {
			var b byte
			for i := uint32(0); i < 8; i++ {
				if (buf[base+x+i] & mask) != 0 {
					b |= 0x80 >> i
				}
			}
			tmp[o] = b
			o++
		}
	}
	copy(buf, tmp)
}

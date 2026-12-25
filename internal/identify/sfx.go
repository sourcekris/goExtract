package identify

import (
	"encoding/binary"
	"io"
)

// CandidateOffsets returns byte offsets where an archive payload may begin.
// Offset 0 is always first; if the input is a DOS MZ or Win32 PE executable
// with trailing overlay data, the overlay offset is appended.
func CandidateOffsets(r io.ReaderAt, size int64) []int64 {
	offsets := []int64{0}
	if size < 64 {
		return offsets
	}

	var mz [64]byte
	if _, err := r.ReadAt(mz[:], 0); err != nil {
		return offsets
	}
	if !((mz[0] == 'M' && mz[1] == 'Z') || (mz[0] == 'Z' && mz[1] == 'M')) {
		return offsets
	}

	// Check for PE header first (Win32/Win64 SFX).
	if peOff, ok := peOverlayOffset(r, size, mz[:]); ok && peOff > 0 && peOff < size {
		offsets = append(offsets, peOff)
		return offsets
	}

	// Fall back to DOS MZ header image size calculation.
	lastPageSize := int64(binary.LittleEndian.Uint16(mz[2:4]))
	pages := int64(binary.LittleEndian.Uint16(mz[4:6]))
	if pages > 0 {
		var mzSize int64
		if lastPageSize == 0 {
			mzSize = pages * 512
		} else {
			mzSize = (pages-1)*512 + lastPageSize
		}
		if mzSize > 0 && mzSize < size {
			offsets = append(offsets, mzSize)
		}
	}

	return offsets
}

func peOverlayOffset(r io.ReaderAt, size int64, mz []byte) (int64, bool) {
	peHeaderOff := int64(binary.LittleEndian.Uint32(mz[60:64]))
	if peHeaderOff < 64 || peHeaderOff+24 > size {
		return 0, false
	}

	var peHdr [24]byte
	if _, err := r.ReadAt(peHdr[:], peHeaderOff); err != nil {
		return 0, false
	}
	if string(peHdr[0:4]) != "PE\x00\x00" {
		return 0, false
	}

	numSections := int(binary.LittleEndian.Uint16(peHdr[6:8]))
	optHeaderSize := int64(binary.LittleEndian.Uint16(peHdr[20:22]))
	secTableOff := peHeaderOff + 24 + optHeaderSize
	if numSections <= 0 || numSections > 96 || secTableOff+int64(numSections)*40 > size {
		return 0, false
	}

	var maxEnd int64
	var sec [40]byte
	for i := 0; i < numSections; i++ {
		if _, err := r.ReadAt(sec[:], secTableOff+int64(i)*40); err != nil {
			return 0, false
		}
		rawSize := int64(binary.LittleEndian.Uint32(sec[16:20]))
		rawPtr := int64(binary.LittleEndian.Uint32(sec[20:24]))
		if end := rawPtr + rawSize; end > maxEnd {
			maxEnd = end
		}
	}

	if maxEnd > 0 && maxEnd < size {
		return maxEnd, true
	}
	return 0, false
}

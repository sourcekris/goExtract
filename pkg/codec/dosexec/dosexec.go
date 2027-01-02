// Package dosexec provides shared MS-DOS MZ executable header parsing,
// geometry calculation, entry-point fingerprinting, and header encoding helpers
// used by DOS executable unpackers and SFX extractors.
package dosexec

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

// HeaderSize is the fixed 28-byte size of a standard MS-DOS MZ header.
const HeaderSize = 28

// Header represents the 14 little-endian 16-bit fields of an MS-DOS MZ header.
type Header struct {
	LastPageBytes uint16
	Pages         uint16
	NumRelocs     uint16
	HeaderParas   uint16
	MinAlloc      uint16
	MaxAlloc      uint16
	SS            uint16
	SP            uint16
	Checksum      uint16
	IP            uint16
	CS            uint16
	RelocOffset   uint16
	OverlayNum    uint16
}

// IsMZ reports whether b starts with an MS-DOS "MZ" or "ZM" signature.
func IsMZ(b []byte) bool {
	return len(b) >= 2 && ((b[0] == 'M' && b[1] == 'Z') || (b[0] == 'Z' && b[1] == 'M'))
}

// ParseHeaderBytes parses a 28-byte MS-DOS MZ header slice.
func ParseHeaderBytes(b []byte) (Header, error) {
	if len(b) < HeaderSize || !IsMZ(b) {
		return Header{}, fmt.Errorf("dosexec: not a valid MZ header")
	}
	return Header{
		LastPageBytes: binary.LittleEndian.Uint16(b[2:4]),
		Pages:         binary.LittleEndian.Uint16(b[4:6]),
		NumRelocs:     binary.LittleEndian.Uint16(b[6:8]),
		HeaderParas:   binary.LittleEndian.Uint16(b[8:10]),
		MinAlloc:      binary.LittleEndian.Uint16(b[10:12]),
		MaxAlloc:      binary.LittleEndian.Uint16(b[12:14]),
		SS:            binary.LittleEndian.Uint16(b[14:16]),
		SP:            binary.LittleEndian.Uint16(b[16:18]),
		Checksum:      binary.LittleEndian.Uint16(b[18:20]),
		IP:            binary.LittleEndian.Uint16(b[20:22]),
		CS:            binary.LittleEndian.Uint16(b[22:24]),
		RelocOffset:   binary.LittleEndian.Uint16(b[24:26]),
		OverlayNum:    binary.LittleEndian.Uint16(b[26:28]),
	}, nil
}

// ParseHeader reads and parses the 28-byte MS-DOS MZ header at offset 0 of r.
func ParseHeader(r io.ReaderAt) (Header, error) {
	var buf [HeaderSize]byte
	if _, err := r.ReadAt(buf[:], 0); err != nil {
		return Header{}, err
	}
	return ParseHeaderBytes(buf[:])
}

// StartCode returns the byte offset where the DOS code image begins (HeaderParas * 16).
func (h Header) StartCode() int64 {
	return int64(h.HeaderParas) * 16
}

// SignedCS returns CS interpreted as a signed 16-bit segment offset relative to the PSP.
func (h Header) SignedCS() int64 {
	return int64(int16(h.CS))
}

// EntryPoint returns the file offset of CS:IP relative to the start of the EXE file.
func (h Header) EntryPoint() int64 {
	return h.StartCode() + h.SignedCS()*16 + int64(h.IP)
}

// EndDOSCode computes the DOS image end offset from Pages and LastPageBytes.
// When maskPages is true, Pages is masked with 0x7FF to match historical DOS
// executable loader behavior (matching deark/fmtutil-exe).
func (h Header) EndDOSCode(maskPages bool) int64 {
	pages := int64(h.Pages)
	if maskPages {
		pages &= 0x7FF
	}
	end := pages * 512
	lfb := int64(h.LastPageBytes)
	if lfb >= 1 && lfb <= 511 {
		end = end - 512 + lfb
	}
	return end
}

// Encode serializes h into a 28-byte little-endian MZ header with "MZ" magic.
func (h Header) Encode() [HeaderSize]byte {
	var out [HeaderSize]byte
	words := [14]uint16{
		0x5A4D,
		h.LastPageBytes,
		h.Pages,
		h.NumRelocs,
		h.HeaderParas,
		h.MinAlloc,
		h.MaxAlloc,
		h.SS,
		h.SP,
		h.Checksum,
		h.IP,
		h.CS,
		h.RelocOffset,
		h.OverlayNum,
	}
	for i, w := range words {
		binary.LittleEndian.PutUint16(out[i*2:(i+1)*2], w)
	}
	return out
}

// SetFileSize populates LastPageBytes and Pages from a final DOS EXE image size.
func (h *Header) SetFileSize(finalSize int64) {
	h.LastPageBytes = uint16(finalSize % 512)
	h.Pages = uint16((finalSize + 511) / 512)
}

// EntryCRC64 computes the 64-bit dual-CRC32 fingerprint of the 64 bytes at ep
// ((crc32(ep[0:32]) << 32) | crc32(ep[32:64])), used to identify DOS unpacker stubs.
func EntryCRC64(r io.ReaderAt, ep int64) (uint64, error) {
	var ep64 [64]byte
	if _, err := r.ReadAt(ep64[:], ep); err != nil {
		return 0, err
	}
	crc1 := crc32.ChecksumIEEE(ep64[0:32])
	crc2 := crc32.ChecksumIEEE(ep64[32:64])
	return (uint64(crc1) << 32) | uint64(crc2), nil
}

// PadTo rounds v up to the next multiple of align (align > 0).
func PadTo(v, align int64) int64 {
	if r := v % align; r != 0 {
		return v + (align - r)
	}
	return v
}

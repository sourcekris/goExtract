// Package lzexe implements unpacking for Fabrice Bellard's LZEXE (v0.90, v0.91,
// v0.91e, and CEBE COM-in-EXE) compressed MS-DOS executables.
package lzexe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	ver090  = 1
	ver091  = 2
	ver091e = 3
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for LZEXE-compressed DOS executables.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "lzexe" }
func (f *Format) Name() string         { return "LZEXE" }
func (f *Format) Extensions() []string { return []string{} }
func (f *Format) Headerless() bool     { return false }

type lzInfo struct {
	ver          int
	startDOSCode int64
	endDOSCode   int64
	overlayLen   int64
	entryPoint   int64
	ephdrPos     int64
	hostMinMem   uint16
	hostMaxMem   uint16

	origIP      uint16
	origCS      int16
	origSP      uint16
	origSS      int16
	cmprLenPara int64
	field5      uint16
	field6      int64
}

func padTo(v, n int64) int64 {
	if r := v % n; r != 0 {
		return v + (n - r)
	}
	return v
}

func parseLZEXE(r io.ReaderAt, size int64) (*lzInfo, error) {
	if size < 400 {
		return nil, fmt.Errorf("lzexe: file too short")
	}
	var mz [28]byte
	if _, err := r.ReadAt(mz[:], 0); err != nil {
		return nil, err
	}
	if !((mz[0] == 'M' && mz[1] == 'Z') || (mz[0] == 'Z' && mz[1] == 'M')) {
		return nil, fmt.Errorf("lzexe: not an MZ executable")
	}
	lfb := int64(binary.LittleEndian.Uint16(mz[2:4]))
	nblocks := int64(binary.LittleEndian.Uint16(mz[4:6]) & 0x7FF)
	hdrPar := int64(binary.LittleEndian.Uint16(mz[8:10]))
	hostMin := binary.LittleEndian.Uint16(mz[10:12])
	hostMax := binary.LittleEndian.Uint16(mz[12:14])
	regIP := int64(binary.LittleEndian.Uint16(mz[20:22]))
	regCS := int64(int16(binary.LittleEndian.Uint16(mz[22:24])))
	if regCS < 0 {
		return nil, fmt.Errorf("lzexe: negative CS")
	}

	startCode := hdrPar * 16
	ephdrPos := startCode + regCS*16
	ep := ephdrPos + regIP
	if ephdrPos < startCode || ep+64 > size {
		return nil, fmt.Errorf("lzexe: entry point out of bounds")
	}

	var ep64 [64]byte
	if _, err := r.ReadAt(ep64[:], ep); err != nil {
		return nil, err
	}
	crc1 := crc32.ChecksumIEEE(ep64[0:32])
	crc2 := crc32.ChecksumIEEE(ep64[32:64])
	epCRC := (uint64(crc1) << 32) | uint64(crc2)

	var ver int
	switch epCRC {
	case 0x4B6802C9CF419437:
		ver = ver090
	case 0x246655C50AE99574:
		ver = ver091
	case 0xD8A60F138F680F0C:
		ver = ver091e
	default:
		return nil, fmt.Errorf("lzexe: unrecognized entry point stub")
	}

	if ephdrPos+18 > size {
		return nil, fmt.Errorf("lzexe: truncated private header")
	}
	var ph [18]byte
	if _, err := r.ReadAt(ph[:], ephdrPos); err != nil {
		return nil, err
	}
	info := &lzInfo{
		ver:          ver,
		startDOSCode: startCode,
		entryPoint:   ep,
		ephdrPos:     ephdrPos,
		hostMinMem:   hostMin,
		hostMaxMem:   hostMax,
		origIP:       binary.LittleEndian.Uint16(ph[0:2]),
		origCS:       int16(binary.LittleEndian.Uint16(ph[2:4])),
		origSP:       binary.LittleEndian.Uint16(ph[4:6]),
		origSS:       int16(binary.LittleEndian.Uint16(ph[6:8])),
		cmprLenPara:  int64(binary.LittleEndian.Uint16(ph[8:10])),
		field5:       binary.LittleEndian.Uint16(ph[10:12]),
		field6:       int64(binary.LittleEndian.Uint16(ph[12:14])),
	}

	endDOS := nblocks * 512
	if lfb >= 1 && lfb <= 511 {
		endDOS = endDOS - 512 + lfb
	}
	info.endDOSCode = endDOS
	if size > endDOS {
		info.overlayLen = size - endDOS
	}

	if ephdrPos-info.cmprLenPara*16 < 0 || ephdrPos+info.field6 > size {
		return nil, fmt.Errorf("lzexe: code/reloc bounds out of range")
	}
	return info, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	info, err := parseLZEXE(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "v0.91"
	switch info.ver {
	case ver090:
		v = "v0.90"
	case ver091e:
		v = "v0.91e"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "LZEXE " + v,
	}
}

func outputName(origName string, isCOM bool) string {
	ext := ".exe"
	if isCOM {
		ext = ".com"
	}
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked" + ext
	}
	oldExt := filepath.Ext(base)
	stem := strings.TrimSuffix(base, oldExt)
	if stem == "" {
		stem = "unpacked"
	}
	return stem + ".unpacked" + ext
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	info, err := parseLZEXE(r, size)
	if err != nil {
		return nil, err
	}
	v := "LZEXE-0.91"
	if info.ver == ver090 {
		v = "LZEXE-0.90"
	} else if info.ver == ver091e {
		v = "LZEXE-0.91e"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName, false),
		Size:           -1,
		CompressedSize: size,
		Method:         v,
	}}, nil
}

func decodeRelocV090(r io.ReaderAt, start, end int64) ([]byte, error) {
	if end < start {
		return nil, fmt.Errorf("lzexe: invalid v0.90 reloc bounds")
	}
	raw := make([]byte, end-start)
	if _, err := r.ReadAt(raw, start); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	pos := 0
	total := 0
	for seg := uint32(0); seg < 0x10000; seg += 0x1000 {
		if pos+2 > len(raw) {
			return nil, fmt.Errorf("lzexe: truncated v0.90 reloc segment")
		}
		cnt := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		for i := 0; i < cnt; i++ {
			if pos+2 > len(raw) || total >= 65535 {
				return nil, fmt.Errorf("lzexe: truncated v0.90 reloc entry")
			}
			offs := binary.LittleEndian.Uint16(raw[pos : pos+2])
			pos += 2
			_ = binary.Write(&out, binary.LittleEndian, offs)
			_ = binary.Write(&out, binary.LittleEndian, uint16(seg))
			total++
		}
	}
	return out.Bytes(), nil
}

func decodeRelocV091(r io.ReaderAt, start, end int64) ([]byte, error) {
	if end < start {
		return nil, fmt.Errorf("lzexe: invalid v0.91 reloc bounds")
	}
	raw := make([]byte, end-start)
	if _, err := r.ReadAt(raw, start); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	pos := 0
	var reloc uint32
	count := 0
	for {
		if pos >= len(raw) || count > 65535 {
			return nil, fmt.Errorf("lzexe: unterminated v0.91 reloc table")
		}
		x := raw[pos]
		pos++
		if x == 0 {
			if pos+2 > len(raw) {
				return nil, fmt.Errorf("lzexe: truncated v0.91 reloc delta")
			}
			x2 := binary.LittleEndian.Uint16(raw[pos : pos+2])
			pos += 2
			if x2 == 0 {
				reloc += 0xFFF0
				continue
			}
			if x2 == 1 {
				break
			}
			reloc += uint32(x2)
		} else {
			reloc += uint32(x)
		}
		_ = binary.Write(&out, binary.LittleEndian, uint16(reloc&0x0F))
		_ = binary.Write(&out, binary.LittleEndian, uint16(reloc>>4))
		count++
	}
	return out.Bytes(), nil
}

func decompressLZEXE(src []byte) ([]byte, error) {
	const winSize = 8192
	const winMask = winSize - 1
	var win [winSize]byte
	winPos := 0

	pos := 0
	var bitBuf uint32
	nBits := 0
	fill16 := func() error {
		if pos+2 > len(src) {
			return io.ErrUnexpectedEOF
		}
		bitBuf = uint32(src[pos]) | (uint32(src[pos+1]) << 8)
		pos += 2
		nBits = 16
		return nil
	}
	getBit := func() (byte, error) {
		if nBits == 0 {
			if err := fill16(); err != nil {
				return 0, err
			}
		}
		v := byte(bitBuf & 1)
		bitBuf >>= 1
		nBits--
		if nBits == 0 && pos+2 <= len(src) {
			_ = fill16()
		}
		return v, nil
	}
	getByte := func() (byte, error) {
		if pos >= len(src) {
			return 0, io.ErrUnexpectedEOF
		}
		b := src[pos]
		pos++
		return b, nil
	}

	var out bytes.Buffer
	for {
		x, err := getBit()
		if err != nil {
			return nil, err
		}
		if x != 0 {
			b, err := getByte()
			if err != nil {
				return nil, err
			}
			win[winPos&winMask] = b
			winPos++
			out.WriteByte(b)
			if _, err := archiveutil.CheckOutputSize(int64(out.Len()), 0); err != nil {
				return nil, fmt.Errorf("lzexe: %w", err)
			}
			continue
		}

		x, err = getBit()
		if err != nil {
			return nil, err
		}
		var matchPos, matchLen int
		if x == 0 {
			x2, err := getBit()
			if err != nil {
				return nil, err
			}
			x3, err := getBit()
			if err != nil {
				return nil, err
			}
			lb, err := getByte()
			if err != nil {
				return nil, err
			}
			matchLen = (int(x2) << 1) + int(x3) + 2
			matchPos = 0xFF - int(lb)
		} else {
			lb, err := getByte()
			if err != nil {
				return nil, err
			}
			hb, err := getByte()
			if err != nil {
				return nil, err
			}
			matchPos = 0x1FFF - ((int(hb&0xF8) << 5) | int(lb))
			if hb&0x07 == 0 {
				xb, err := getByte()
				if err != nil {
					return nil, err
				}
				if xb == 0 {
					break
				}
				if xb == 1 {
					continue
				}
				matchLen = int(xb) + 1
			} else {
				matchLen = int(hb&0x07) + 2
			}
		}

		srcIdx := winPos - 1 - matchPos
		for k := 0; k < matchLen; k++ {
			b := win[(srcIdx+k)&winMask]
			win[winPos&winMask] = b
			winPos++
			out.WriteByte(b)
		}
		if _, err := archiveutil.CheckOutputSize(int64(out.Len()), 0); err != nil {
			return nil, fmt.Errorf("lzexe: %w", err)
		}
	}
	return out.Bytes(), nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	info, err := parseLZEXE(r, size)
	if err != nil {
		return err
	}

	var relocTable []byte
	if info.ver == ver090 {
		relocTable, err = decodeRelocV090(r, info.ephdrPos+413, info.ephdrPos+info.field6)
	} else {
		relocTable, err = decodeRelocV091(r, info.ephdrPos+344, info.ephdrPos+info.field6)
	}
	if err != nil {
		return err
	}

	ipos1 := info.ephdrPos - info.cmprLenPara*16
	compData, err := archiveutil.ReadSlice(r, size, ipos1, info.ephdrPos-ipos1)
	if err != nil {
		return err
	}
	dcmpr, err := decompressLZEXE(compData)
	if err != nil {
		return fmt.Errorf("lzexe: decompress: %w", err)
	}

	// Check for CEBE COM-in-EXE wrapper
	isCEBE := false
	if info.overlayLen == 0 && len(relocTable) == 0 && len(dcmpr) > 8 && len(dcmpr) <= 65288 {
		guestEP := int(info.origCS)*16 + int(info.origIP)
		if guestEP == len(dcmpr)-8 {
			var tag [5]byte
			if _, err := r.ReadAt(tag[:], info.entryPoint+233); err == nil && string(tag[:]) == "*CEP*" {
				if bytes.Equal(dcmpr[guestEP:], []byte{0x33, 0xDB, 0x53, 0xBB, 0x00, 0x01, 0x53, 0xC3}) {
					isCEBE = true
				}
			}
		}
	}

	var finalBytes []byte
	if isCEBE {
		finalBytes = dcmpr[:len(dcmpr)-8]
	} else {
		const finalRelocPos = 28
		finalStartCode := padTo(finalRelocPos+int64(len(relocTable)), 16)
		finalFileSize := finalStartCode + int64(len(dcmpr))

		finalMinMem := info.hostMinMem
		finalMaxMem := info.hostMaxMem
		if info.hostMaxMem != 0 {
			finalMinMem -= info.field5 + uint16((info.field6+15)/16) + 9
			if info.hostMaxMem != 0xFFFF {
				finalMaxMem -= info.hostMinMem - finalMinMem
			}
		}

		var out bytes.Buffer
		hdr := [14]uint16{
			0x5A4D,
			uint16(finalFileSize % 512),
			uint16((finalFileSize + 511) / 512),
			uint16(len(relocTable) / 4),
			uint16(finalStartCode / 16),
			finalMinMem,
			finalMaxMem,
			uint16(info.origSS),
			info.origSP,
			0,
			info.origIP,
			uint16(info.origCS),
			finalRelocPos,
			0,
		}
		for _, w := range hdr {
			_ = binary.Write(&out, binary.LittleEndian, w)
		}
		out.Write(relocTable)
		for int64(out.Len()) < finalStartCode {
			out.WriteByte(0)
		}
		out.Write(dcmpr)

		if info.overlayLen > 0 {
			ov, err := archiveutil.ReadSlice(r, size, info.endDOSCode, info.overlayLen)
			if err == nil {
				out.Write(ov)
			}
		}
		finalBytes = out.Bytes()
	}

	v := "LZEXE-0.91"
	if info.ver == ver090 {
		v = "LZEXE-0.90"
	} else if info.ver == ver091e {
		v = "LZEXE-0.91e"
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName, isCEBE),
		Size:           int64(len(finalBytes)),
		CompressedSize: size,
		Method:         v,
	}, bytes.NewReader(finalBytes))
}

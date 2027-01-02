// Package exepack implements unpacking for Microsoft EXEPACK-compressed
// MS-DOS .EXE executables.
package exepack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dosexec"
	"github.com/sourcekris/goExtract/pkg/format"
)

var (
	sigEpilog   = []byte{0xCD, 0x21, 0xB8, 0xFF, 0x4C, 0xCD, 0x21}
	sigRelocPtr = []byte{0x0E, 0x1F, 0x8B, 0x1E, 0x04, 0x00, 0xFC, 0x33}
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Microsoft EXEPACK executables.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "exepack" }
func (f *Format) Name() string         { return "Microsoft EXEPACK" }
func (f *Format) Extensions() []string { return []string{} }
func (f *Format) Headerless() bool     { return false }

type epInfo struct {
	startDOSCode  int64
	endDOSCode    int64
	overlayLen    int64
	relocTablePos int64
	entryPoint    int64
	hostRegCS     int64
	hostRegIP     int64
	hostMinMem    uint16
	hostMaxMem    uint16
	hdrPos        int64
	epilogPos     int64
	decoderLen    int64

	origIP      uint16
	origCS      int16
	exepackSize int64
	origSP      uint16
	origSS      int16
	destLen     int64
	skipLen     int64
}

func parseEXEPACK(r io.ReaderAt, size int64) (*epInfo, error) {
	if size < 320 {
		return nil, fmt.Errorf("exepack: file too short")
	}
	mz, err := dosexec.ParseHeader(r)
	if err != nil {
		return nil, fmt.Errorf("exepack: %w", err)
	}
	regIP := int64(mz.IP)
	regCS := mz.SignedCS()
	if mz.NumRelocs != 0 || (regIP != 16 && regIP != 18 && regIP != 20) {
		return nil, fmt.Errorf("exepack: non-matching MZ fields")
	}
	startCode := mz.StartCode()
	hdrPos := startCode + regCS*16
	ep := hdrPos + regIP
	if hdrPos < startCode || ep < 28 || ep+300 > size {
		return nil, fmt.Errorf("exepack: entry point out of bounds")
	}

	epCRC, err := dosexec.EntryCRC64(r, ep)
	if err != nil {
		return nil, err
	}

	knownCRC := epCRC == 0xA6EA214E6C16EE72 || epCRC == 0x4E04ABAAC5D3B465 || epCRC == 0x1F449CA73852E197
	var rb [2]byte
	_, _ = r.ReadAt(rb[:], ep-2)
	hasRB := rb[0] == 'R' && rb[1] == 'B'
	if !knownCRC && !(mz.SP == 128 && hasRB) {
		return nil, fmt.Errorf("exepack: unrecognized stub")
	}

	// Search ep+200..ep+300 for the INT 21h exit epilog
	var epWin [100]byte
	if _, err := r.ReadAt(epWin[:], ep+200); err != nil {
		return nil, err
	}
	epiIdx := bytes.Index(epWin[:], sigEpilog)
	if epiIdx < 0 {
		return nil, fmt.Errorf("exepack: epilog not found")
	}
	epilogPos := ep + 200 + int64(epiIdx)

	// Read EXEPACK header (16, 18, or 20 bytes)
	var eh [20]byte
	if _, err := r.ReadAt(eh[:regIP], hdrPos); err != nil {
		return nil, err
	}
	info := &epInfo{
		startDOSCode:  startCode,
		relocTablePos: int64(mz.RelocOffset),
		entryPoint:    ep,
		hostRegCS:     regCS,
		hostRegIP:     regIP,
		hostMinMem:    mz.MinAlloc,
		hostMaxMem:    mz.MaxAlloc,
		hdrPos:        hdrPos,
		epilogPos:     epilogPos,
		origIP:        binary.LittleEndian.Uint16(eh[0:2]),
		origCS:        int16(binary.LittleEndian.Uint16(eh[2:4])),
		exepackSize:   int64(binary.LittleEndian.Uint16(eh[6:8])),
	}
	off := 8
	if regIP == 20 {
		off += 2
	}
	info.origSP = binary.LittleEndian.Uint16(eh[off : off+2])
	info.origSS = int16(binary.LittleEndian.Uint16(eh[off+2 : off+4]))
	info.destLen = int64(binary.LittleEndian.Uint16(eh[off+4 : off+6]))
	if regIP >= 18 {
		info.skipLen = int64(binary.LittleEndian.Uint16(eh[off+6 : off+8]))
	} else {
		info.skipLen = 1
	}

	endDOS := mz.EndDOSCode(true)
	info.endDOSCode = endDOS
	if size > endDOS {
		info.overlayLen = size - endDOS
	}

	// Find decoder length (distance from entry_point to compressed reloc table)
	var hay [100]byte
	if _, err := r.ReadAt(hay[:], ep+100); err == nil {
		if idx := bytes.Index(hay[:], sigRelocPtr); idx >= 2 {
			n := int64(binary.LittleEndian.Uint16(hay[idx-2 : idx]))
			info.decoderLen = n - regIP
		}
	}
	if info.decoderLen < 180 || info.decoderLen > 400 {
		var pBuf [2]byte
		if _, err := r.ReadAt(pBuf[:], epilogPos-2); err == nil {
			n := int64(binary.LittleEndian.Uint16(pBuf[:]))
			info.decoderLen = n + 22 - regIP
		}
	}
	if info.decoderLen < 180 || info.decoderLen > 400 {
		return nil, fmt.Errorf("exepack: invalid decoder length %d", info.decoderLen)
	}
	if hdrPos+info.exepackSize > size || ep+info.decoderLen > hdrPos+info.exepackSize {
		return nil, fmt.Errorf("exepack: reloc table out of bounds")
	}

	return info, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseEXEPACK(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "EXEPACK",
	}
}

func outputName(origName string) string {
	return format.DeriveUnpackedExeName(origName, ".exe")
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	if _, err := parseEXEPACK(r, size); err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         "EXEPACK",
	}}, nil
}

func decodeRelocTable(r io.ReaderAt, start, end int64) ([]byte, error) {
	if end < start {
		return nil, fmt.Errorf("exepack: invalid reloc bounds")
	}
	raw := make([]byte, end-start)
	if _, err := r.ReadAt(raw, start); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	pos := 0
	countTotal := 0
	for seg := uint32(0); seg < 0x10000; seg += 0x1000 {
		if pos+2 > len(raw) {
			return nil, fmt.Errorf("exepack: truncated reloc segment 0x%04x", seg)
		}
		cnt := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		for i := 0; i < cnt; i++ {
			if pos+2 > len(raw) || countTotal >= 65535 {
				return nil, fmt.Errorf("exepack: truncated reloc entry")
			}
			offs := binary.LittleEndian.Uint16(raw[pos : pos+2])
			pos += 2
			_ = binary.Write(&out, binary.LittleEndian, offs)
			_ = binary.Write(&out, binary.LittleEndian, uint16(seg))
			countTotal++
		}
	}
	return out.Bytes(), nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	info, err := parseEXEPACK(r, size)
	if err != nil {
		return err
	}

	relocTable, err := decodeRelocTable(r, info.entryPoint+info.decoderLen, info.hdrPos+info.exepackSize)
	if err != nil {
		return err
	}

	compLen := 16 * (info.hostRegCS - info.skipLen + 1)
	uncompLen := 16 * (info.destLen - info.skipLen + 1)
	if compLen <= 0 || uncompLen <= 0 || info.startDOSCode+compLen > size {
		return fmt.Errorf("exepack: invalid code lengths (comp=%d uncomp=%d)", compLen, uncompLen)
	}
	if _, err := archiveutil.CheckOutputSize(uncompLen, 0); err != nil {
		return fmt.Errorf("exepack: %w", err)
	}

	bufLen := compLen
	if uncompLen > bufLen {
		bufLen = uncompLen
	}
	buf := make([]byte, bufLen)
	if _, err := r.ReadAt(buf[:compLen], info.startDOSCode); err != nil {
		return err
	}

	src := compLen
	dst := uncompLen
	for {
		if src < 1 {
			return fmt.Errorf("exepack: source underflow")
		}
		src--
		op := buf[src]
		if op >= 0xB0 && op <= 0xB3 {
			if src < 2 {
				return fmt.Errorf("exepack: truncated count")
			}
			hi := int64(buf[src-1])
			lo := int64(buf[src-2])
			src -= 2
			count := (hi << 8) | lo
			if dst < count {
				return fmt.Errorf("exepack: destination underflow")
			}
			if op == 0xB0 || op == 0xB1 {
				if src < 1 {
					return fmt.Errorf("exepack: truncated fill byte")
				}
				src--
				fill := buf[src]
				for i := int64(0); i < count; i++ {
					dst--
					buf[dst] = fill
				}
			} else {
				if src < count {
					return fmt.Errorf("exepack: truncated literal run")
				}
				for i := int64(0); i < count; i++ {
					src--
					dst--
					buf[dst] = buf[src]
				}
			}
		} else if op == 0xFF && dst == uncompLen {
			continue
		} else {
			return fmt.Errorf("exepack: invalid opcode 0x%02x", op)
		}
		if op == 0xB1 || op == 0xB3 {
			break
		}
	}
	dcmprCode := buf[:uncompLen]

	// Reconstruct MZ EXE
	finalRelocPos := int64(28)
	finalRelocPosField := int64(28)
	if len(relocTable) == 0 && info.relocTablePos <= info.startDOSCode {
		finalRelocPosField = info.relocTablePos
		if info.relocTablePos >= 28 {
			finalRelocPos = info.relocTablePos
		}
	} else if info.relocTablePos >= 28 && info.relocTablePos <= info.startDOSCode {
		finalRelocPos = info.relocTablePos
		finalRelocPosField = info.relocTablePos
	}
	finalStartCode := dosexec.PadTo(finalRelocPos+int64(len(relocTable)), 16)
	finalFileSize := finalStartCode + int64(len(dcmprCode))

	cmprProgMem := dosexec.PadTo((info.endDOSCode-info.startDOSCode)+int64(info.hostMinMem)*16, 16)
	var finalMinMem int64
	if cmprProgMem >= int64(len(dcmprCode)) {
		finalMinMem = dosexec.PadTo(cmprProgMem-int64(len(dcmprCode)), 16) / 16
	}

	var out bytes.Buffer
	outHdr := dosexec.Header{
		NumRelocs:   uint16(len(relocTable) / 4),
		HeaderParas: uint16(finalStartCode / 16),
		MinAlloc:    uint16(finalMinMem),
		MaxAlloc:    info.hostMaxMem,
		SS:          uint16(info.origSS),
		SP:          info.origSP,
		IP:          info.origIP,
		CS:          uint16(info.origCS),
		RelocOffset: uint16(finalRelocPosField),
	}
	outHdr.SetFileSize(finalFileSize)
	hdrBytes := outHdr.Encode()
	out.Write(hdrBytes[:])
	if finalRelocPos > 28 {
		extra := make([]byte, finalRelocPos-28)
		_, _ = r.ReadAt(extra, 28)
		out.Write(extra)
	}
	out.Write(relocTable)
	for int64(out.Len()) < finalStartCode {
		out.WriteByte(0)
	}
	out.Write(dcmprCode)

	if info.overlayLen > 0 {
		ov, err := archiveutil.ReadSlice(r, size, info.endDOSCode, info.overlayLen)
		if err == nil {
			out.Write(ov)
		}
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(out.Len()),
		CompressedSize: size,
		Method:         "EXEPACK",
	}, bytes.NewReader(out.Bytes()))
}

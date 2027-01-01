// Package spacemaker implements unpacking for Realia Spacemaker compressed
// MS-DOS .COM and .EXE executables (v1.03 / v1.06).
package spacemaker

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	preambleSize  = 25
	maxRelocs     = 65535
)

var smEntrySig = []byte{0x9C, 0x55, 0x56, 0x8C, 0xCD, 0x83, 0xC5, 0x10, 0x8D, 0xB6}

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Realia Spacemaker executables.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "spacemaker" }
func (f *Format) Name() string         { return "Realia Spacemaker" }
func (f *Format) Extensions() []string { return []string{} }
func (f *Format) Headerless() bool     { return false }

type smInfo struct {
	hostIsEXE     bool
	origWasEXE    bool
	ver           int
	codePos       int64
	endDOSCode    int64
	overlayLen    int64
	hostMinAlloc  uint16
	decoderPos1   int64
	decoderPos2   int64
	numChains     int64
	part1Pos      int64
	part1Len      int64
	part2Pos      int64
	part2EndPos   int64
	part2Len      int64
	part3Pos      int64
	part3Len      int64
	origLen       int64
	cmprLen       int64
	regSS         uint16
	regSP         uint16
	regIP         uint16
	regCS         uint16
}

func padTo(v, n int64) int64 {
	if r := v % n; r != 0 {
		return v + (n - r)
	}
	return v
}

func parseSpacemaker(r io.ReaderAt, size int64) (*smInfo, error) {
	if size < 256 {
		return nil, fmt.Errorf("spacemaker: file too short")
	}
	var lead [28]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return nil, err
	}

	info := &smInfo{}
	if (lead[0] == 'M' && lead[1] == 'Z') || (lead[0] == 'Z' && lead[1] == 'M') {
		lfb := int64(binary.LittleEndian.Uint16(lead[2:4]))
		nblocks := int64(binary.LittleEndian.Uint16(lead[4:6]) & 0x7FF)
		numRelocs := binary.LittleEndian.Uint16(lead[6:8])
		hdrPar := int64(binary.LittleEndian.Uint16(lead[8:10]))
		hostMin := binary.LittleEndian.Uint16(lead[10:12])
		regSP := binary.LittleEndian.Uint16(lead[16:18])
		regIP := binary.LittleEndian.Uint16(lead[20:22])
		regCS := int16(binary.LittleEndian.Uint16(lead[22:24]))
		if numRelocs != 0 || regSP != 0x0100 || regIP != 0x0100 || regCS != -16 {
			return nil, fmt.Errorf("spacemaker: non-matching MZ header")
		}
		info.hostIsEXE = true
		info.origWasEXE = true
		info.codePos = hdrPar * 16
		info.hostMinAlloc = hostMin
		endDOS := nblocks * 512
		if lfb >= 1 && lfb <= 511 {
			endDOS = endDOS - 512 + lfb
		}
		info.endDOSCode = endDOS
		if size > endDOS {
			info.overlayLen = size - endDOS
		}
	}

	if info.codePos < 0 || info.codePos+25 > size {
		return nil, fmt.Errorf("spacemaker: code pos out of bounds")
	}
	var ep [25]byte
	if _, err := r.ReadAt(ep[:], info.codePos); err != nil {
		return nil, err
	}
	if !bytes.Equal(ep[:10], smEntrySig) {
		return nil, fmt.Errorf("spacemaker: entry signature mismatch")
	}

	tmpSeg := int64(binary.LittleEndian.Uint16(ep[10:12]))
	tmpOffs := int64(binary.LittleEndian.Uint16(ep[14:16]))
	jmpPos := 16*tmpSeg + tmpOffs
	if jmpPos < preambleSize || info.codePos+jmpPos+16 > size {
		return nil, fmt.Errorf("spacemaker: invalid decoder jump offset %d", jmpPos)
	}
	var dHead [16]byte
	if _, err := r.ReadAt(dHead[:], info.codePos+jmpPos); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(dHead[0:2]) != 0x5751 {
		return nil, fmt.Errorf("spacemaker: invalid decoder prologue")
	}
	info.decoderPos1 = jmpPos
	switch binary.BigEndian.Uint16(dHead[13:15]) {
	case 0xD78C:
		info.ver = 103
		info.decoderPos2 = info.decoderPos1 + 7 + 44
	case 0x8EC5:
		info.ver = 106
		info.decoderPos2 = info.decoderPos1 + 7
	default:
		return nil, fmt.Errorf("spacemaker: unsupported decoder version")
	}

	if info.codePos+info.decoderPos2+209 > size {
		return nil, fmt.Errorf("spacemaker: truncated decoder block")
	}
	var dec [209]byte
	if _, err := r.ReadAt(dec[:], info.codePos+info.decoderPos2); err != nil {
		return nil, err
	}

	info.numChains = int64(binary.LittleEndian.Uint16(dec[63:65]))
	p2Seg := int64(binary.LittleEndian.Uint16(dec[114:116]))
	p2Off := int64(binary.LittleEndian.Uint16(dec[119:121]))
	info.part2EndPos = p2Seg*16 + p2Off + 1

	origSeg := int64(binary.LittleEndian.Uint16(dec[123:125]))
	origOff := int64(binary.LittleEndian.Uint16(dec[128:130]))
	info.origLen = origSeg*16 + origOff + 1

	info.regSS = binary.LittleEndian.Uint16(dec[194:196])
	info.regSP = binary.LittleEndian.Uint16(dec[199:201])
	info.regIP = binary.LittleEndian.Uint16(dec[205:207])
	info.regCS = binary.LittleEndian.Uint16(dec[207:209])

	info.part1Pos = info.part2EndPos
	info.part2Pos = preambleSize
	info.part3Pos = info.part1Pos + preambleSize
	info.part3Len = info.decoderPos1 - info.part3Pos
	info.part1Len = info.origLen
	if info.part1Len > preambleSize {
		info.part1Len = preambleSize
	}
	info.part2Len = info.part2EndPos - info.part2Pos
	info.cmprLen = info.part1Len + info.part2Len

	if info.part2Len < 0 || info.part3Len < 0 || info.origLen <= 0 || info.origLen > 0x100000 {
		return nil, fmt.Errorf("spacemaker: invalid section bounds")
	}
	if info.codePos+info.part1Pos+info.part1Len > size {
		return nil, fmt.Errorf("spacemaker: part1 out of bounds")
	}
	if info.part3Len != 0 {
		info.origWasEXE = true
	}

	tag := binary.BigEndian.Uint32(dec[26:30])
	switch tag {
	case 0x8BC4050A:
		// COM (unless hostIsEXE or part3Len != 0)
	case 0x90909090:
		info.origWasEXE = true
	default:
		return nil, fmt.Errorf("spacemaker: unrecognized decoder marker 0x%08x", tag)
	}
	if info.origWasEXE && info.part3Len != info.numChains*5 {
		return nil, fmt.Errorf("spacemaker: reloc table length mismatch")
	}

	return info, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	info, err := parseSpacemaker(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("Spacemaker v%d.%02d", info.ver/100, info.ver%100),
	}
}

func outputName(info *smInfo, origName string) string {
	ext := ".com"
	if info.origWasEXE {
		ext = ".exe"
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
	info, err := parseSpacemaker(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(info, opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         fmt.Sprintf("Spacemaker-v%d.%02d", info.ver/100, info.ver%100),
	}}, nil
}

type relocItem struct {
	cmprPos  uint32
	dcmprPos uint32
	val      [2]byte
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	info, err := parseSpacemaker(r, size)
	if err != nil {
		return err
	}
	if _, err := archiveutil.CheckOutputSize(info.origLen, 0); err != nil {
		return fmt.Errorf("spacemaker: %w", err)
	}

	cmprCode := make([]byte, info.cmprLen)
	if info.part1Len > 0 {
		if _, err := r.ReadAt(cmprCode[:info.part1Len], info.codePos+info.part1Pos); err != nil {
			return err
		}
	}
	if info.part2Len > 0 {
		if _, err := r.ReadAt(cmprCode[preambleSize:preambleSize+info.part2Len], info.codePos+info.part2Pos); err != nil {
			return err
		}
	}

	var relocs []relocItem
	if info.origWasEXE && info.numChains > 0 {
		chainBuf := make([]byte, info.part3Len)
		if _, err := r.ReadAt(chainBuf, info.codePos+info.part3Pos); err != nil {
			return err
		}
		for c := int64(0); c < info.numChains; c++ {
			rec := chainBuf[c*5 : c*5+5]
			baseAddr := int64(rec[0]) * 4096
			val := [2]byte{rec[1], rec[2]}
			curLow := binary.LittleEndian.Uint16(rec[3:5])
			chainCnt := 0
			for curLow != 0xFFFF {
				if len(relocs) >= maxRelocs || chainCnt >= maxRelocs {
					return fmt.Errorf("spacemaker: reloc limit exceeded")
				}
				curAddr := baseAddr + int64(curLow)
				if curAddr+2 > int64(len(cmprCode)) {
					return fmt.Errorf("spacemaker: reloc address %d out of bounds", curAddr)
				}
				newLow := binary.LittleEndian.Uint16(cmprCode[curAddr : curAddr+2])
				if newLow != 0xFFFF && newLow+2 > curLow {
					return fmt.Errorf("spacemaker: non-decreasing reloc chain")
				}
				relocs = append(relocs, relocItem{cmprPos: uint32(curAddr), val: val})
				chainCnt++
				curLow = newLow
			}
		}
		sort.Slice(relocs, func(i, j int) bool { return relocs[i].cmprPos < relocs[j].cmprPos })
		for _, rl := range relocs {
			cmprCode[rl.cmprPos] = rl.val[0]
			cmprCode[rl.cmprPos+1] = rl.val[1]
		}
	}

	// Decompress backward from end of cmprCode to preambleSize
	dcmpr := make([]byte, info.origLen)
	for i := range relocs {
		if relocs[i].cmprPos >= preambleSize {
			break
		}
		relocs[i].dcmprPos = relocs[i].cmprPos
	}
	copy(dcmpr[:info.part1Len], cmprCode[:info.part1Len])

	if info.origLen > preambleSize {
		ipos := info.cmprLen
		opos := info.origLen
		nRelocsLeft := len(relocs)

		for ipos > preambleSize {
			ipos--
			b0 := cmprCode[ipos]
			var isRun bool
			var count int64
			if b0&0x01 != 0 {
				if ipos <= preambleSize {
					return fmt.Errorf("spacemaker: truncated 2-byte control")
				}
				ipos--
				b1 := cmprCode[ipos]
				isRun = (b1 & 0x01) != 0
				count = (int64(b0&0xFE) << 6) | int64(b1>>1)
			} else if b0&0x02 != 0 {
				isRun = true
				count = int64(b0 >> 2)
			} else {
				isRun = false
				count = int64(b0 >> 2)
			}

			if !isRun && count == 0 {
				count = ipos - preambleSize
			}
			opos -= count
			if opos < preambleSize {
				return fmt.Errorf("spacemaker: output underflow")
			}
			if !isRun {
				ipos -= count
				if ipos < preambleSize {
					return fmt.Errorf("spacemaker: input underflow")
				}
				for nRelocsLeft > 0 && relocs[nRelocsLeft-1].cmprPos >= uint32(ipos) {
					relocs[nRelocsLeft-1].dcmprPos = uint32(opos) + (relocs[nRelocsLeft-1].cmprPos - uint32(ipos))
					nRelocsLeft--
				}
				copy(dcmpr[opos:opos+count], cmprCode[ipos:ipos+count])
			}
		}
		if ipos != preambleSize || opos != preambleSize {
			return fmt.Errorf("spacemaker: decompression alignment mismatch (i=%d o=%d)", ipos, opos)
		}
	}

	for i := range relocs {
		if relocs[i].dcmprPos > 0xFFFFF {
			return fmt.Errorf("spacemaker: invalid relocated pos 0x%x", relocs[i].dcmprPos)
		}
		if i > 0 && relocs[i].dcmprPos < relocs[i-1].dcmprPos+2 {
			return fmt.Errorf("spacemaker: overlapping relocations")
		}
	}

	var finalBytes []byte
	if !info.origWasEXE {
		finalBytes = dcmpr
	} else {
		var out bytes.Buffer
		finalRelocPos := int64(28)
		finalStartCode := padTo(finalRelocPos+int64(len(relocs))*4, 16)
		finalFileSize := finalStartCode + info.origLen

		var minAlloc int64
		if !info.hostIsEXE {
			minAlloc = 0x1000
		} else {
			hostCodeBytes := info.endDOSCode - info.codePos
			minAlloc = int64(info.hostMinAlloc)
			if hostCodeBytes < info.origLen {
				minAlloc -= padTo(info.origLen-hostCodeBytes, 16) / 16
				if minAlloc < 0 {
					minAlloc = 0
				}
			}
		}

		hdr := [14]uint16{
			0x5A4D,
			uint16(finalFileSize % 512),
			uint16((finalFileSize + 511) / 512),
			uint16(len(relocs)),
			uint16(finalStartCode / 16),
			uint16(minAlloc),
			0xFFFF,
			info.regSS,
			info.regSP,
			0,
			info.regIP,
			info.regCS,
			uint16(finalRelocPos),
			0,
		}
		for _, w := range hdr {
			_ = binary.Write(&out, binary.LittleEndian, w)
		}
		for _, rl := range relocs {
			seg := uint16((rl.dcmprPos & 0x000FF000) >> 4)
			offs := uint16(rl.dcmprPos & 0x0FFF)
			_ = binary.Write(&out, binary.LittleEndian, offs)
			_ = binary.Write(&out, binary.LittleEndian, seg)
		}
		for int64(out.Len()) < finalStartCode {
			out.WriteByte(0)
		}
		out.Write(dcmpr)

		if info.hostIsEXE && info.overlayLen > 0 {
			ov, err := archiveutil.ReadSlice(r, size, info.endDOSCode, info.overlayLen)
			if err == nil {
				nonZero := false
				for _, b := range ov {
					if b != 0 {
						nonZero = true
						break
					}
				}
				if nonZero {
					out.Write(ov)
				}
			}
		}
		finalBytes = out.Bytes()
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(info, opts.OriginalName),
		Size:           int64(len(finalBytes)),
		CompressedSize: size,
		Method:         fmt.Sprintf("Spacemaker-v%d.%02d", info.ver/100, info.ver%100),
	}, bytes.NewReader(finalBytes))
}

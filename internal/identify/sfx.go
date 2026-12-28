package identify

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sfxMaxHeadScanBytes    = 512 * 1024 // scan first 512 KiB for DOS/Win16/Amiga/Atari/X68k/ELF SFX stubs
	sfxPostOverlayScanSize = 64 * 1024  // scan 64 KiB past PE/NE/MZ overlay for Win32 SFX config headers
	sfxMaxScanChunk        = 64 * 1024  // max overlap-safe chunk when scanning
	sfxMaxEOCDWindow       = 66 * 1024  // max ZIP EOCD search window from EOF
)

// CandidateOffsets returns exact zero-cost byte offsets where an archive payload
// may begin: offset 0 is always first, followed by any exact PE, NE (Win16), or
// DOS MZ executable overlay offset.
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

	// Check for Win16 NE executable header.
	if neOff, ok := neOverlayOffset(r, size, mz[:]); ok && neOff > 0 && neOff < size {
		offsets = append(offsets, neOff)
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

func neOverlayOffset(r io.ReaderAt, size int64, mz []byte) (int64, bool) {
	neOff := int64(binary.LittleEndian.Uint32(mz[60:64]))
	if neOff < 64 || neOff+64 > size {
		return 0, false
	}
	var neHdr [64]byte
	if _, err := r.ReadAt(neHdr[:], neOff); err != nil {
		return 0, false
	}
	if neHdr[0] != 'N' || neHdr[1] != 'E' {
		return 0, false
	}
	segCount := int(binary.LittleEndian.Uint16(neHdr[28:30]))
	segTabRel := int64(binary.LittleEndian.Uint16(neHdr[34:36]))
	alignShift := uint(binary.LittleEndian.Uint16(neHdr[50:52]))
	if alignShift == 0 {
		alignShift = 9
	}
	if alignShift > 16 || segCount <= 0 || segCount > 256 {
		return 0, false
	}
	segTabOff := neOff + segTabRel
	if segTabOff+int64(segCount)*8 > size {
		return 0, false
	}
	var maxEnd int64
	var seg [8]byte
	for i := 0; i < segCount; i++ {
		if _, err := r.ReadAt(seg[:], segTabOff+int64(i)*8); err != nil {
			return 0, false
		}
		sector := int64(binary.LittleEndian.Uint16(seg[0:2]))
		segLen := int64(binary.LittleEndian.Uint16(seg[2:4]))
		if sector == 0 {
			continue
		}
		if segLen == 0 {
			segLen = 65536
		}
		end := (sector << alignShift) + segLen
		if end > maxEnd {
			maxEnd = end
		}
	}
	if maxEnd > 0 && maxEnd < size {
		return maxEnd, true
	}
	return 0, false
}

// isExecutableStub reports whether the leading bytes look like a known SFX
// executable stub (DOS MZ / Win16 NE / Win32 PE, DOS .COM, Amiga Hunk, Atari
// GEMDOS, Sharp X68000 Human68k, ELF, or PMarc -pms- SFX).
func isExecutableStub(head []byte) bool {
	if len(head) < 8 {
		return false
	}
	// DOS MZ / Win16 NE / Win32+ PE
	if (head[0] == 'M' && head[1] == 'Z') || (head[0] == 'Z' && head[1] == 'M') {
		return true
	}
	// Amiga Hunk executable (.run): 00 00 03 F3
	if head[0] == 0x00 && head[1] == 0x00 && head[2] == 0x03 && head[3] == 0xF3 {
		return true
	}
	// Atari ST GEMDOS executable (.tos / .prg): 60 1A
	if head[0] == 0x60 && head[1] == 0x1A {
		return true
	}
	// Sharp X68000 Human68k executable (.x): "HU"
	if head[0] == 'H' && head[1] == 'U' {
		return true
	}
	// ELF executable
	if head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' {
		return true
	}
	// MS-DOS .COM stubs: short JMP (0xEB) or near JMP (0xE9)
	if head[0] == 0xEB || head[0] == 0xE9 {
		return true
	}
	// PMarc2 .COM SFX header starts with 2-byte LHA lead + "-pms-"
	if len(head) >= 7 && string(head[2:7]) == "-pms-" {
		return true
	}
	return false
}

type scanWindow struct {
	start int64
	end   int64
}

func buildSFXScanWindows(size int64, exactOffsets []int64) []scanWindow {
	var wins []scanWindow
	// 1. Prioritize post-overlay window for PE/NE/MZ stubs with SFX config headers
	// (e.g. DECLHA3 / WinSFX / WinRAR / 7z / SQX / ACE stubs).
	for _, ov := range exactOffsets {
		if ov > 0 && ov < size {
			end := ov + sfxPostOverlayScanSize
			if end > size {
				end = size
			}
			wins = append(wins, scanWindow{start: ov, end: end})
		}
	}
	// 2. Bounded head window (first 512 KiB) for .COM, Win16 NE, Amiga, Atari, X68k, ELF stubs.
	headEnd := int64(sfxMaxHeadScanBytes)
	if headEnd > size {
		headEnd = size
	}
	if headEnd > 1 {
		wins = append(wins, scanWindow{start: 1, end: headEnd})
	}
	return wins
}

type sfxNativeRule struct {
	fmtID   string
	pattern []byte
	delta   int64
}

// High-specificity multi-byte archive signatures for bounded SFX scanning.
// Every hit is strictly validated via Format.Probe requiring ConfidenceExact.
var sfxNativeRules = []sfxNativeRule{
	{fmtID: "ace", pattern: []byte("**ACE**"), delta: 7},
	{fmtID: "sqx", pattern: []byte("-sqx-"), delta: 2},
	{fmtID: "sqz", pattern: []byte("HLSQZ"), delta: 0},
	{fmtID: "imp", pattern: []byte("IMP\n"), delta: 0},
	{fmtID: "uha", pattern: []byte("UHA\x06"), delta: 0},
	{fmtID: "asd", pattern: []byte("ASD01\x1a"), delta: 0},
	{fmtID: "asd", pattern: []byte("ASD02\x1a"), delta: 0},
	{fmtID: "esp", pattern: []byte("ESP>"), delta: 0},
	{fmtID: "uc", pattern: []byte("UC2\x1a"), delta: 0},
	{fmtID: "lim", pattern: []byte("LM\x1a"), delta: 0},
	{fmtID: "bsa", pattern: []byte("\xffBSG"), delta: 0},
	{fmtID: "bsa", pattern: []byte("\xffBSA"), delta: 0},
	{fmtID: "caz", pattern: []byte("CAZIP\x04"), delta: 0},
	{fmtID: "lza", pattern: []byte{0x0c, 0x04, 0x0d, 'C', 'h', 'f', 'L', 'Z', '_', '2'}, delta: 0},
	{fmtID: "arcfs", pattern: []byte("Archive\x00"), delta: 0},
	{fmtID: "alz", pattern: []byte("ALZ\x01"), delta: 0},
	{fmtID: "egg", pattern: []byte("EGGA"), delta: 0},
}

func isLHAMethodAt(buf []byte, p int) (fmtID string, ok bool) {
	if p+5 > len(buf) || buf[p] != '-' || buf[p+4] != '-' {
		return "", false
	}
	b1, b2, b3 := buf[p+1], buf[p+2], buf[p+3]
	switch {
	case b1 == 'l' && b2 == 'h':
		if (b3 >= '0' && b3 <= '7') || b3 == 'd' || b3 == 'x' {
			return "lhark", true
		}
	case b1 == 'l' && b2 == 'z':
		if b3 == '4' || b3 == '5' || b3 == 's' {
			return "lzs", true
		}
	case b1 == 'p' && b2 == 'm':
		if b3 == '0' || b3 == '1' || b3 == '2' {
			return "pma", true
		}
	}
	return "", false
}

// scanNativeSFX searches bounded executable-stub windows for embedded native
// archive payloads. Every candidate offset is validated via the target format's
// Probe (requiring ConfidenceExact). If onlyFmtID is non-empty, only that format
// is considered (for -f/--format overrides).
func scanNativeSFX(r io.ReaderAt, size int64, exactOffsets []int64, onlyFmtID string) (Match, bool) {
	if size < 32 {
		return Match{}, false
	}
	var head [16]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return Match{}, false
	}
	if !isExecutableStub(head[:]) {
		return Match{}, false
	}

	windows := buildSFXScanWindows(size, exactOffsets)
	tried := make(map[int64]bool)

	// Track best LHA-family candidate by smallest trailing bytes after the final
	// member (defeats embedded help archives like SFXUsage.txt inside Amiga sfx.run
	// while still supporting Atari SFX stubs that place stub code after the archive).
	var bestLHA Match
	var bestLHATrailing int64 = 1<<62 - 1

	for _, w := range windows {
		winLen := w.end - w.start
		if winLen <= 0 {
			continue
		}
		buf := make([]byte, winLen)
		if _, err := r.ReadAt(buf, w.start); err != nil && err != io.EOF {
			continue
		}

		// 1. Check specific multi-byte native format rules.
		for _, rule := range sfxNativeRules {
			if onlyFmtID != "" && rule.fmtID != onlyFmtID {
				continue
			}
			f, ok := format.ByID(rule.fmtID)
			if !ok {
				continue
			}
			searchPos := 0
			for searchPos < len(buf) {
				idx := bytes.Index(buf[searchPos:], rule.pattern)
				if idx < 0 {
					break
				}
				hit := searchPos + idx
				searchPos = hit + 1
				candOff := w.start + int64(hit) - rule.delta
				if candOff <= 0 || candOff >= size || tried[candOff] {
					continue
				}
				tried[candOff] = true
				subSize := size - candOff
				sr := io.NewSectionReader(r, candOff, subSize)
				if pr := f.Probe(sr, subSize); pr.Confidence >= format.ConfidenceExact {
					return Match{
						Kind:       KindNative,
						Format:     f,
						ID:         f.ID(),
						Name:       f.Name(),
						Variant:    pr.Variant,
						Confidence: pr.Confidence,
						Source:     "probe+sfx",
						DataOffset: candOff,
					}, true
				}
			}
		}

		// 2. Check LHA-family (-lh*-, -lz*-, -pm*-) candidates.
		if onlyFmtID == "" || onlyFmtID == "lhark" || onlyFmtID == "lzs" || onlyFmtID == "pma" {
			for p := 0; p+5 <= len(buf); p++ {
				if buf[p] != '-' {
					continue
				}
				fmtID, ok := isLHAMethodAt(buf, p)
				if !ok || (onlyFmtID != "" && fmtID != onlyFmtID) {
					continue
				}
				hdrOff := w.start + int64(p) - 2
				if hdrOff <= 0 || hdrOff+22 > size || tried[hdrOff] {
					continue
				}
				// Fast pre-filter on header level byte (offset +20) and level-0/1 8-bit sum.
				if p >= 2 && p-2+21 <= len(buf) {
					hlev := buf[p-2+20]
					if hlev > 3 {
						continue
					}
					if hlev <= 1 {
						hdrLen := int(buf[p-2])
						wantSum := buf[p-1]
						if hdrLen < 20 || p+hdrLen > len(buf) {
							continue
						}
						var sum byte
						for _, b := range buf[p : p+hdrLen] {
							sum += b
						}
						if sum != wantSum {
							continue
						}
					}
				}
				tried[hdrOff] = true
				f, ok := format.ByID(fmtID)
				if !ok {
					continue
				}
				subSize := size - hdrOff
				sr := io.NewSectionReader(r, hdrOff, subSize)
				pr := f.Probe(sr, subSize)
				if pr.Confidence < format.ConfidenceExact {
					continue
				}
				members, err := lzhuf.ParseLHAMembers(sr, subSize, nil)
				if err != nil || len(members) == 0 {
					continue
				}
				last := members[len(members)-1]
				trailing := subSize - (last.DataOffset + last.PackedSize)
				if trailing < 0 {
					continue
				}
				if bestLHA.Kind != KindNative || trailing < bestLHATrailing {
					bestLHATrailing = trailing
					bestLHA = Match{
						Kind:       KindNative,
						Format:     f,
						ID:         f.ID(),
						Name:       f.Name(),
						Variant:    pr.Variant,
						Confidence: pr.Confidence,
						Source:     "probe+sfx",
						DataOffset: hdrOff,
					}
				}
			}
		}
	}

	if bestLHA.Kind == KindNative {
		return bestLHA, true
	}
	return Match{}, false
}

// scanSystemSFX checks bounded post-overlay executable windows for
// structurally validated common system-package SFX payloads (7z, RAR, CAB, ZIP).
func scanSystemSFX(r io.ReaderAt, size int64, exactOffsets []int64) (Match, bool) {
	if size < 64 {
		return Match{}, false
	}
	var head [16]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return Match{}, false
	}
	if !isExecutableStub(head[:]) {
		return Match{}, false
	}

	// For MZ/PE/NE executables, only scan starting at the exact overlay offset so
	// literal magic byte constants in .rdata (e.g. inside archiver binaries
	// themselves) never trigger false positives.
	var windows []scanWindow
	for _, ov := range exactOffsets {
		if ov > 0 && ov < size {
			end := ov + sfxPostOverlayScanSize
			if end > size {
				end = size
			}
			windows = append(windows, scanWindow{start: ov, end: end})
		}
	}
	if len(windows) == 0 && !((head[0] == 'M' && head[1] == 'Z') || (head[0] == 'Z' && head[1] == 'M')) {
		headEnd := int64(sfxMaxHeadScanBytes)
		if headEnd > size {
			headEnd = size
		}
		if headEnd > 1 {
			windows = append(windows, scanWindow{start: 1, end: headEnd})
		}
	}
	if len(windows) == 0 {
		return Match{}, false
	}

	eocdChecked := false
	hasZipEOCD := false
	checkZipEOCD := func() bool {
		if eocdChecked {
			return hasZipEOCD
		}
		eocdChecked = true
		tailLen := int64(sfxMaxEOCDWindow)
		if tailLen > size {
			tailLen = size
		}
		tail := make([]byte, tailLen)
		if _, err := r.ReadAt(tail, size-tailLen); err == nil {
			hasZipEOCD = bytes.LastIndex(tail, []byte("PK\x05\x06")) >= 0
		}
		return hasZipEOCD
	}

	type sysSFXRule struct {
		id       string
		name     string
		pattern  []byte
		validate func(off int64) bool
	}
	rules := []sysSFXRule{
		{
			id: "7z", name: "7-Zip", pattern: []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c},
			validate: func(off int64) bool {
				var h [32]byte
				if off+32 > size {
					return false
				}
				if _, err := r.ReadAt(h[:], off); err != nil {
					return false
				}
				// Major version 0; nextHeaderOff + nextHeaderSize within file bounds.
				if h[6] != 0 {
					return false
				}
				nextOff := binary.LittleEndian.Uint64(h[12:20])
				nextLen := binary.LittleEndian.Uint64(h[20:28])
				rem := uint64(size - (off + 32))
				return nextOff <= rem && nextLen <= rem-nextOff
			},
		},
		{
			id: "rar", name: "RAR", pattern: []byte{'R', 'a', 'r', '!', 0x1a, 0x07},
			validate: func(off int64) bool {
				var h [8]byte
				if off+8 > size {
					return false
				}
				if _, err := r.ReadAt(h[:], off); err != nil {
					return false
				}
				// RAR4: 0x00, RAR5: 0x01 0x00
				return h[6] == 0x00 || (h[6] == 0x01 && h[7] == 0x00)
			},
		},
		{
			id: "cab", name: "Microsoft CAB", pattern: []byte("MSCF\x00\x00\x00\x00"),
			validate: func(off int64) bool {
				var h [36]byte
				if off+36 > size {
					return false
				}
				if _, err := r.ReadAt(h[:], off); err != nil {
					return false
				}
				cbCab := int64(binary.LittleEndian.Uint32(h[8:12]))
				cFiles := binary.LittleEndian.Uint16(h[28:30])
				return cbCab > 36 && off+cbCab <= size && cFiles > 0
			},
		},
		{
			id: "zip", name: "ZIP", pattern: []byte("PK\x03\x04"),
			validate: func(off int64) bool {
				return off+30 <= size && checkZipEOCD()
			},
		},
	}

	for _, w := range windows {
		winLen := w.end - w.start
		if winLen <= 0 {
			continue
		}
		buf := make([]byte, winLen)
		if _, err := r.ReadAt(buf, w.start); err != nil && err != io.EOF {
			continue
		}
		for _, rule := range rules {
			searchPos := 0
			for searchPos < len(buf) {
				idx := bytes.Index(buf[searchPos:], rule.pattern)
				if idx < 0 {
					break
				}
				hit := searchPos + idx
				searchPos = hit + 1
				candOff := w.start + int64(hit)
				if rule.validate(candOff) {
					return Match{
						Kind:       KindSystemPackage,
						ID:         rule.id,
						Name:       rule.name,
						Confidence: format.ConfidenceExact,
						Source:     "system-magic+sfx",
						DataOffset: candOff,
					}, true
				}
			}
		}
	}
	return Match{}, false
}

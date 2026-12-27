package x

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	xMethodStore = 0
	xMethodXLZ   = 1
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Stig Valentini's X1 v0.95a (.x) archives,
// supporting single-file and solid-group entries, Store (method 0), and XLZ
// (method 1, 64 KiB LZ77 with static Huffman tables and adaptive symbol ranking),
// with header checksum and dual (compressed + uncompressed) IEEE CRC-32 checks.
type Format struct{}

func (*Format) ID() string           { return "x" }
func (*Format) Name() string         { return "X1 Archive" }
func (*Format) Extensions() []string { return []string{"x"} }
func (*Format) Headerless() bool     { return false }

type xEntry struct {
	name     string
	origSize uint32
	compSize uint32
	origCRC  uint32
	compCRC  uint32
	modTime  time.Time
	attr     uint16
	method   byte
	groupIdx int
	groupOff int64
}

type xGroup struct {
	method   byte
	dataOff  int64
	compSize uint32
	compCRC  uint32
	origSize uint64
	files    []int
}

type parsedX struct {
	files  []xEntry
	groups []xGroup
}

// dirPrefixLen returns the length of the directory prefix (including trailing separator),
// matching X1DOS.EXE @ 0x3773C.
func dirPrefixLen(p string) int {
	for i := len(p); i > 0; i-- {
		c := p[i-1]
		if c == '\\' || c == '/' || c == ':' {
			return i
		}
	}
	return 0
}

// reconstructName applies X1's path/extension delta coding (flags & 0x03),
// matching X1DOS.EXE @ 0x134DD..0x1360C.
func reconstructName(prev, raw string, mode byte) string {
	if prev == "" || mode == 0 {
		return raw
	}
	dirLen := dirPrefixLen(prev)
	switch mode {
	case 1:
		return prev[:dirLen] + raw
	case 2:
		extIdx := dirLen
		for extIdx < len(prev) && prev[extIdx] != '.' {
			extIdx++
		}
		return prev[:dirLen] + raw + prev[extIdx:]
	case 3:
		// Strip one directory component if prev ends with separator.
		d := dirLen
		if len(prev) > 0 && (prev[len(prev)-1] == '\\' || prev[len(prev)-1] == '/') {
			if d > 0 {
				d--
				for d > 0 && prev[d-1] != '\\' && prev[d-1] != '/' && prev[d-1] != ':' {
					d--
				}
			}
		}
		extIdx := d
		for extIdx < len(prev) && prev[extIdx] != '.' {
			extIdx++
		}
		return prev[:d] + raw + prev[extIdx:]
	}
	return raw
}

func parseArchive(r io.ReaderAt, size int64) (*parsedX, error) {
	if size < 18 {
		return nil, errors.New("x: archive too small")
	}
	arc := &parsedX{}
	var off int64
	inSolid := false
	var prevRawName string
	var curFiles []int
	var curOrigSum uint64

	for off < size {
		hdrStart := off
		if !inSolid {
			if off+2 > size {
				break
			}
			var sig [2]byte
			if _, err := r.ReadAt(sig[:], off); err != nil {
				return nil, err
			}
			if sig[0] != 'X' || sig[1] != '1' {
				if len(arc.files) > 0 {
					break
				}
				return nil, errors.New("x: invalid signature")
			}
			off += 2
		}

		bodyStart := off
		// Minimum fixed header body before filename is 12 bytes (solid continuation with 16-bit size & 1-byte nameLen).
		if bodyStart+12 > size {
			return nil, errors.New("x: truncated member header")
		}
		// Read up to 48 bytes for fixed header fields (max fixed header is ~28 bytes).
		maxFixed := int64(48)
		if bodyStart+maxFixed > size {
			maxFixed = size - bodyStart
		}
		buf := make([]byte, maxFixed)
		if _, err := r.ReadAt(buf, bodyStart); err != nil {
			return nil, err
		}

		flags := buf[0]
		isSolidCont := (flags & 0x40) != 0
		is16BitSize := (flags & 0x10) != 0
		is8BitName := (flags & 0x20) != 0
		hasDate := (flags & 0x04) != 0
		hasOSAttr := (flags & 0x08) != 0

		if (flags & 0x80) != 0 {
			return nil, errors.New("x: encrypted archives are not supported")
		}

		pos := 2 // skip flags + checksum
		dosTime := binary.LittleEndian.Uint16(buf[pos : pos+2])
		pos += 2
		origCRC := binary.LittleEndian.Uint32(buf[pos : pos+4])
		pos += 4

		var compCRC uint32
		if !isSolidCont {
			if pos+4 > len(buf) {
				return nil, errors.New("x: truncated header (compCRC)")
			}
			compCRC = binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
		}

		var origSize, compSize uint32
		if is16BitSize {
			if pos+2 > len(buf) {
				return nil, errors.New("x: truncated header (origSize16)")
			}
			origSize = uint32(binary.LittleEndian.Uint16(buf[pos : pos+2]))
			pos += 2
			if !isSolidCont {
				if inSolid {
					if pos+4 > len(buf) {
						return nil, errors.New("x: truncated header (compSize32)")
					}
					compSize = binary.LittleEndian.Uint32(buf[pos : pos+4])
					pos += 4
				} else {
					if pos+2 > len(buf) {
						return nil, errors.New("x: truncated header (compSize16)")
					}
					compSize = uint32(binary.LittleEndian.Uint16(buf[pos : pos+2]))
					pos += 2
				}
			}
		} else {
			if pos+4 > len(buf) {
				return nil, errors.New("x: truncated header (origSize32)")
			}
			origSize = binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
			if !isSolidCont {
				if pos+4 > len(buf) {
					return nil, errors.New("x: truncated header (compSize32)")
				}
				compSize = binary.LittleEndian.Uint32(buf[pos : pos+4])
				pos += 4
			}
		}

		var nameLen int
		if is8BitName {
			if pos+1 > len(buf) {
				return nil, errors.New("x: truncated header (nameLen8)")
			}
			nameLen = int(buf[pos])
			pos++
		} else {
			if pos+2 > len(buf) {
				return nil, errors.New("x: truncated header (nameLen16)")
			}
			nameLen = int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
			pos += 2
		}

		var method byte
		if !isSolidCont {
			if pos+1 > len(buf) {
				return nil, errors.New("x: truncated header (method)")
			}
			method = buf[pos]
			pos++
		}

		var dosDate uint16
		if hasDate {
			if pos+2 > len(buf) {
				return nil, errors.New("x: truncated header (dosDate)")
			}
			dosDate = binary.LittleEndian.Uint16(buf[pos : pos+2])
			pos += 2
		}

		var attr uint16
		if hasOSAttr {
			if pos+3 > len(buf) {
				return nil, errors.New("x: truncated header (osAttr)")
			}
			osType := buf[pos]
			if osType == 0 {
				attr = uint16(buf[pos+1])
			} else if osType == 3 {
				attr = binary.LittleEndian.Uint16(buf[pos+1 : pos+3])
			}
			pos += 3
		}

		// Verify 8-bit sum checksum over fixed header body (0x13078..0x1308F).
		var sum byte
		for i := 0; i < pos; i++ {
			sum += buf[i]
		}
		if sum != 0 {
			return nil, fmt.Errorf("x: header checksum mismatch at offset %d (sum=0x%02x)", hdrStart, sum)
		}

		if nameLen == 0 || bodyStart+int64(pos)+int64(nameLen) > size {
			return nil, errors.New("x: invalid or truncated filename")
		}
		nameBytes := make([]byte, nameLen)
		if _, err := r.ReadAt(nameBytes, bodyStart+int64(pos)); err != nil {
			return nil, err
		}
		if nameBytes[0] == 0 {
			return nil, errors.New("x: empty filename")
		}
		fullRaw := reconstructName(prevRawName, string(nameBytes), flags&0x03)
		prevRawName = fullRaw
		cleanName := strings.TrimLeft(strings.ReplaceAll(fullRaw, "\\", "/"), "/")
		if cleanName == "" {
			return nil, errors.New("x: empty cleaned filename")
		}

		dataOff := bodyStart + int64(pos) + int64(nameLen)
		grpIdx := len(arc.groups)
		fIdx := len(arc.files)
		arc.files = append(arc.files, xEntry{
			name:     cleanName,
			origSize: origSize,
			compSize: compSize,
			origCRC:  origCRC,
			compCRC:  compCRC,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			attr:     attr,
			method:   method,
			groupIdx: grpIdx,
			groupOff: int64(curOrigSum),
		})
		curFiles = append(curFiles, fIdx)
		curOrigSum += uint64(origSize)

		if isSolidCont {
			inSolid = true
			off = dataOff
			continue
		}

		if dataOff+int64(compSize) > size {
			return nil, fmt.Errorf("x: member %q payload exceeds archive bounds", cleanName)
		}
		// Backfill method onto all files in this group.
		for _, idx := range curFiles {
			arc.files[idx].method = method
		}
		arc.groups = append(arc.groups, xGroup{
			method:   method,
			dataOff:  dataOff,
			compSize: compSize,
			compCRC:  compCRC,
			origSize: curOrigSum,
			files:    curFiles,
		})
		curFiles = nil
		curOrigSum = 0
		inSolid = false
		off = dataOff + int64(compSize)
	}

	if inSolid {
		return nil, errors.New("x: truncated solid group")
	}
	if len(arc.files) == 0 {
		return nil, errors.New("x: no entries found")
	}
	return arc, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 18 {
		return format.ProbeResult{}
	}
	var sig [2]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if sig[0] != 'X' || sig[1] != '1' {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "X1",
	}
}

func xMethodName(m byte) string {
	switch m {
	case xMethodStore:
		return "Store"
	case xMethodXLZ:
		return "XLZ"
	default:
		return fmt.Sprintf("X1-M%d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(arc.files))
	for _, fe := range arc.files {
		entries = append(entries, format.Entry{
			Name:           fe.name,
			Size:           int64(fe.origSize),
			CompressedSize: int64(fe.compSize),
			ModTime:        fe.modTime,
			Method:         xMethodName(fe.method),
			CRC:            fe.origCRC,
			HasCRC:         true,
			IsDir:          (fe.attr&0x10) != 0 && fe.origSize == 0,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, grp := range arc.groups {
		payload := make([]byte, grp.compSize)
		if grp.compSize > 0 {
			if _, err := r.ReadAt(payload, grp.dataOff); err != nil {
				return err
			}
		}
		if gotCompCRC := crc32.ChecksumIEEE(payload); gotCompCRC != grp.compCRC {
			return fmt.Errorf("x: compressed payload CRC-32 mismatch: got 0x%08x, want 0x%08x", gotCompCRC, grp.compCRC)
		}

		var plain []byte
		switch grp.method {
		case xMethodStore:
			if uint64(len(payload)) != grp.origSize {
				return fmt.Errorf("x: stored size mismatch: got %d, want %d", len(payload), grp.origSize)
			}
			plain = payload
		case xMethodXLZ:
			plain, err = decompressXLZ(payload, grp.origSize)
			if err != nil {
				return fmt.Errorf("x: XLZ decode failed: %w", err)
			}
		default:
			return fmt.Errorf("x: unsupported compression method %d", grp.method)
		}

		for _, fIdx := range grp.files {
			fe := arc.files[fIdx]
			isDir := (fe.attr&0x10) != 0 && fe.origSize == 0
			entry := format.Entry{
				Name:           fe.name,
				Size:           int64(fe.origSize),
				CompressedSize: int64(fe.compSize),
				ModTime:        fe.modTime,
				Method:         xMethodName(fe.method),
				CRC:            fe.origCRC,
				HasCRC:         true,
				IsDir:          isDir,
			}
			if isDir {
				if err := sink.WriteEntry(entry, nil); err != nil {
					return err
				}
				continue
			}
			end := fe.groupOff + int64(fe.origSize)
			if end > int64(len(plain)) {
				return fmt.Errorf("x: file %q exceeds decoded stream", fe.name)
			}
			fileData := plain[fe.groupOff:end]
			if gotCRC := crc32.ChecksumIEEE(fileData); gotCRC != fe.origCRC {
				return fmt.Errorf("x: %s CRC-32 mismatch: got 0x%08x, want 0x%08x", fe.name, gotCRC, fe.origCRC)
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(fileData)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------- XLZ (Method 1) Decompressor (X1DOS.EXE @ 0x291D0) ----------
// XLZ is a 64 KiB (0xF9E0) window, 32-bit arithmetic-coded variant of Harri Hirvola's
// HA ASC algorithm (64 length codes, 17 position codes, adaptive binary-tree models).

const (
	xlzWinSize  = 0xF9E0 // 63,968 bytes
	xlzPosCodes = 17     // log2(0xF9E0) + 1
	xlzLenCodes = 64
	xlzChrCodes = 256

	xlzTTMax   = 6000
	xlzTTStep  = 40
	xlzChrMax  = 1000
	xlzLenMax  = 6000
	xlzLenStep = 8
	xlzPosMax  = 6000
	xlzPosStep = 24
)

var (
	xlzTTConLit   = [4]uint8{0, 2, 0, 2}
	xlzTTConMatch = [4]uint8{1, 3, 1, 3}
)

type xlzArith struct {
	src []byte
	pos int
	g   uint16
	l   uint32
	h   uint32
	v   uint32
}

func (a *xlzArith) nextBit() uint32 {
	a.g <<= 1
	if (a.g & 0xFF) == 0 {
		var b byte
		if a.pos < len(a.src) {
			b = a.src[a.pos]
			a.pos++
		}
		a.g = (uint16(b) << 1) | 1
	}
	return uint32((a.g >> 8) & 1)
}

func (a *xlzArith) init(src []byte) {
	a.src = src
	a.pos = 0
	a.g = 0
	a.l = 0
	a.h = 0xFFFFFFFF
	a.v = 0
	for i := 0; i < 32; i++ {
		a.v = (a.v << 1) | a.nextBit()
	}
}

func (a *xlzArith) thresholdVal(tot uint32) uint32 {
	if tot == 0 {
		return 0
	}
	r := uint64(a.h-a.l) + 1
	num := (uint64(a.v-a.l)+1)*uint64(tot) - 1
	return uint32(num / r)
}

func (a *xlzArith) in(low, high, tot uint32) {
	if tot == 0 {
		return
	}
	r := uint64(a.h-a.l) + 1
	a.h = a.l + uint32((r*uint64(high))/uint64(tot)-1)
	a.l = a.l + uint32((r*uint64(low))/uint64(tot))
	for {
		if ((a.l ^ a.h) & 0x80000000) == 0 {
			a.l <<= 1
			a.h = (a.h << 1) | 1
			a.v = (a.v << 1) | a.nextBit()
		} else if (a.l&0x40000000) != 0 && (a.h&0x40000000) == 0 {
			a.l = (a.l << 1) & 0x7FFFFFFF
			a.h = (a.h << 1) | 0x80000001
			a.v = ((a.v << 1) ^ 0x80000000) | a.nextBit()
		} else {
			return
		}
	}
}

func xlzTabInit(tab []uint16, n int, initVal uint16) {
	for i := n; i < 2*n; i++ {
		tab[i] = initVal
	}
	for i, j := n-1, (n-1)*2; i > 0; i, j = i-1, j-2 {
		tab[i] = tab[j] + tab[j+1]
	}
}

func xlzTabScale(tab []uint16, n int) {
	for i := 2*n - 1; i >= n; i-- {
		if tab[i] > 1 {
			tab[i] >>= 1
		}
	}
	for i, j := n-1, (n-1)*2; i > 0; i, j = i-1, j-2 {
		tab[i] = tab[j] + tab[j+1]
	}
}

func xlzTabUpdate(tab []uint16, n, sym int, step, maxTot uint16) {
	for i := sym + n; i > 0; i >>= 1 {
		tab[i] += step
	}
	if tab[1] >= maxTot {
		xlzTabScale(tab, n)
	}
}

func xlzTabZero(tab []uint16, n, sym int) {
	idx := sym + n
	v := tab[idx]
	for i := idx; i > 0; i >>= 1 {
		tab[i] -= v
	}
}

func xlzTabFind(tab []uint16, n int, tv uint16) (sym int, low uint16) {
	i := 2
	var lt uint16
	for {
		if lt+tab[i] <= tv {
			lt += tab[i]
			i++
		}
		if i >= n {
			return i - n, lt
		}
		i <<= 1
	}
}

func decompressXLZ(src []byte, origSize uint64) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	if origSize > uint64(archiveutil.DefaultMaxMemberBytes) {
		return nil, archiveutil.ErrSizeLimitExceeded
	}
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	var ac xlzArith
	ac.init(src)

	var (
		tta = [4]uint16{xlzTTStep, xlzTTStep, xlzTTStep, xlzTTStep}
		ttb = [4]uint16{xlzTTStep, xlzTTStep, xlzTTStep, xlzTTStep}
		ctx uint8

		ctab  [2 * xlzChrCodes]uint16
		ctab1 [2 * xlzChrCodes]uint16
		ltab  [2 * xlzLenCodes]uint16
		ltab1 [2 * xlzLenCodes]uint16
		ptab  [2 * xlzPosCodes]uint16

		ces   uint16 = 1
		les   uint16 = 8
		ccnt  uint16 = 0
		pmax  uint16 = 1
		pstep uint16 = 0
		npt   uint16 = 1
	)

	xlzTabInit(ltab[:], xlzLenCodes, 0)
	xlzTabInit(ltab1[:], xlzLenCodes, 1)
	xlzTabInit(ctab[:], xlzChrCodes, 0)
	xlzTabInit(ctab1[:], xlzChrCodes, 1)
	xlzTabInit(ptab[:], xlzPosCodes, 0)
	xlzTabUpdate(ptab[:], xlzPosCodes, 0, xlzPosStep, xlzPosMax)

	win := make([]byte, xlzWinSize)
	wPos := 0
	out := make([]byte, 0, initCap)

	for {
		tot2 := tta[ctx] + ttb[ctx]
		tot := uint32(tot2) + 1
		tv := uint16(ac.thresholdVal(tot))

		if tv < tta[ctx] {
			// Literal byte (0x29265..0x2965E)
			ac.in(0, uint32(tta[ctx]), tot)
			tta[ctx] += xlzTTStep
			if tot2 >= xlzTTMax {
				if tta[ctx] > 1 {
					tta[ctx] >>= 1
				}
				if ttb[ctx] > 1 {
					ttb[ctx] >>= 1
				}
			}
			ctx = xlzTTConLit[ctx]

			ctot := uint32(ctab[1]) + uint32(ces)
			ctv := uint16(ac.thresholdVal(ctot))
			var sym int
			if ctv >= ctab[1] {
				if ces == 0 || ctab1[1] == 0 {
					return nil, errors.New("XLZ invalid literal escape")
				}
				ac.in(uint32(ctab[1]), ctot, ctot)
				ctv1 := uint16(ac.thresholdVal(uint32(ctab1[1])))
				var lt uint16
				sym, lt = xlzTabFind(ctab1[:], xlzChrCodes, ctv1)
				ac.in(uint32(lt), uint32(lt+ctab1[xlzChrCodes+sym]), uint32(ctab1[1]))
				xlzTabZero(ctab1[:], xlzChrCodes, sym)
				if ctab1[1] != 0 {
					ces++
				} else {
					ces = 0
				}
				lo := sym - 8
				if lo < 0 {
					lo = 0
				}
				hi := sym + 8
				if hi > 0xFF {
					hi = 0xFF
				}
				for k := lo; k < hi; k++ {
					if ctab1[xlzChrCodes+k] != 0 {
						xlzTabUpdate(ctab1[:], xlzChrCodes, k, 1, xlzChrMax)
					}
				}
			} else {
				var lt uint16
				sym, lt = xlzTabFind(ctab[:], xlzChrCodes, ctv)
				ac.in(uint32(lt), uint32(lt+ctab[xlzChrCodes+sym]), ctot)
			}
			xlzTabUpdate(ctab[:], xlzChrCodes, sym, 1, xlzChrMax)
			if ctab[xlzChrCodes+sym] == 3 {
				// Matches X1DOS.EXE @ 0x4057a (HA asc.c): ces -= (ces > 1) ? 1 : (ces - 1),
				// which unconditionally sets ces = 1 when ces <= 1 (including ces == 0).
				if ces > 1 {
					ces--
				} else {
					ces = 1
				}
			}

			win[wPos] = byte(sym)
			wPos++
			if wPos == xlzWinSize {
				wPos = 0
			}
			out = append(out, byte(sym))
			if uint64(len(out)) > origSize {
				return nil, errors.New("XLZ output exceeds original size")
			}
			if ccnt < xlzWinSize {
				ccnt++
			}
		} else if tv < tot2 {
			// LZ77 match (0x2966C..0x29E24)
			ac.in(uint32(tta[ctx]), uint32(tot2), tot)
			ttb[ctx] += xlzTTStep
			if tot2 >= xlzTTMax {
				if tta[ctx] > 1 {
					tta[ctx] >>= 1
				}
				if ttb[ctx] > 1 {
					ttb[ctx] >>= 1
				}
			}
			ctx = xlzTTConMatch[ctx]

			for pmax < ccnt {
				xlzTabUpdate(ptab[:], xlzPosCodes, int(npt), xlzPosStep, xlzPosMax)
				npt++
				pstep = pmax
				pmax += pmax
				if pmax == 0 {
					pmax = 0xFFFF
				}
			}

			ptv := uint16(ac.thresholdVal(uint32(ptab[1])))
			pSym, plt := xlzTabFind(ptab[:], xlzPosCodes, ptv)
			ac.in(uint32(plt), uint32(plt+ptab[xlzPosCodes+pSym]), uint32(ptab[1]))
			xlzTabUpdate(ptab[:], xlzPosCodes, pSym, xlzPosStep, xlzPosMax)

			dist := pSym
			if pSym > 1 {
				base := uint16(1 << uint(pSym-1))
				var span uint16
				if base == pstep {
					span = ccnt - pstep
				} else {
					span = base
				}
				if span == 0 {
					return nil, errors.New("XLZ invalid match span")
				}
				off := ac.thresholdVal(uint32(span))
				ac.in(off, off+1, uint32(span))
				dist = int(base) + int(off)
			}

			ltot := uint32(ltab[1]) + uint32(les)
			ltv := uint16(ac.thresholdVal(ltot))
			var lSym int
			if ltv >= ltab[1] {
				if les == 0 || ltab1[1] == 0 {
					return nil, errors.New("XLZ invalid length escape")
				}
				ac.in(uint32(ltab[1]), ltot, ltot)
				ltv1 := uint16(ac.thresholdVal(uint32(ltab1[1])))
				var lt uint16
				lSym, lt = xlzTabFind(ltab1[:], xlzLenCodes, ltv1)
				ac.in(uint32(lt), uint32(lt+ltab1[xlzLenCodes+lSym]), uint32(ltab1[1]))
				xlzTabZero(ltab1[:], xlzLenCodes, lSym)
				if ltab1[1] != 0 {
					les += xlzLenStep
				} else {
					les = 0
				}
				lo := lSym - 4
				if lo < 0 {
					lo = 0
				}
				hi := lSym + 4
				if hi > 0x3F {
					hi = 0x3F
				}
				for k := lo; k < hi; k++ {
					if ltab1[xlzLenCodes+k] != 0 {
						xlzTabUpdate(ltab1[:], xlzLenCodes, k, 1, xlzLenMax)
					}
				}
			} else {
				var lt uint16
				lSym, lt = xlzTabFind(ltab[:], xlzLenCodes, ltv)
				ac.in(uint32(lt), uint32(lt+ltab[xlzLenCodes+lSym]), ltot)
			}
			xlzTabUpdate(ltab[:], xlzLenCodes, lSym, xlzLenStep, xlzLenMax)
			if ltab[xlzLenCodes+lSym] == 0x18 {
				// Matches X1DOS.EXE / HA asc.c: les -= (les > 8) ? 8 : (les - 1).
				if les > xlzLenStep {
					les -= xlzLenStep
				} else {
					les = 1
				}
			}

			var matchLen int
			if lSym == 0x0F {
				matchLen = 0x30F + 3
			} else if lSym >= 0x10 {
				extra := ac.thresholdVal(16)
				ac.in(extra, extra+1, 16)
				matchLen = ((lSym - 0x10) << 4) + int(extra) + 0x0F + 3
			} else {
				matchLen = lSym + 3
			}

			if ccnt < xlzWinSize {
				if int(ccnt)+matchLen > xlzWinSize {
					ccnt = xlzWinSize
				} else {
					ccnt += uint16(matchLen)
				}
			}

			d := dist + 1
			srcPos := wPos - d
			if srcPos < 0 {
				srcPos += xlzWinSize
			}
			if uint64(len(out))+uint64(matchLen) > origSize {
				return nil, errors.New("XLZ match output exceeds original size")
			}
			for k := 0; k < matchLen; k++ {
				b := win[srcPos]
				srcPos++
				if srcPos == xlzWinSize {
					srcPos = 0
				}
				win[wPos] = b
				wPos++
				if wPos == xlzWinSize {
					wPos = 0
				}
				out = append(out, b)
			}
		} else {
			// EOF symbol (0x29666 -> 0x29E25)
			break
		}
	}

	if uint64(len(out)) != origSize {
		return nil, fmt.Errorf("XLZ size mismatch: got %d, want %d", len(out), origSize)
	}
	return out, nil
}

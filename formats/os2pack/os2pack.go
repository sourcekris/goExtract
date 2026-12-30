// Package os2pack implements extraction for IBM OS/2 PACK archives
// (signatures A5 96 FE FF, A5 96 FF FF, A5 96 00 14, A5 96 14 0A) using
// IBM's 12-bit LRU-evicted LZW codec.
package os2pack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	minHeaderLen  = 10
	maxMembers    = 65535
	lzwMaxTable   = 4096
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for IBM OS/2 PACK archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "os2pack" }
func (f *Format) Name() string         { return "OS/2 PACK Archive" }
func (f *Format) Extensions() []string { return []string{"pak", "pk2", "os2", "@"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name         string
	cmprPos      int64
	cmprLen      int64
	origLen      int64
	origLenKnown bool
	modTime      time.Time
}

func isValidSig(sig uint32) bool {
	return sig == 0xa596feff || sig == 0xa596ffff || sig == 0xa5960014 || sig == 0xa596140a || sig == 0xa596fdff
}

func parseArchive(r io.ReaderAt, size int64) (uint16, []member, error) {
	if size < minHeaderLen {
		return 0, nil, fmt.Errorf("os2pack: file too short")
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return 0, nil, err
	}
	sig0 := binary.BigEndian.Uint32(head[:])
	if !isValidSig(sig0) {
		return 0, nil, fmt.Errorf("os2pack: invalid signature 0x%08x", sig0)
	}
	fmtCode := binary.LittleEndian.Uint16(head[2:4])

	var members []member
	var pos int64
	for {
		if pos+minHeaderLen > size {
			return 0, nil, fmt.Errorf("os2pack: truncated member header at %d", pos)
		}
		var sigBuf [4]byte
		if _, err := r.ReadAt(sigBuf[:], pos); err != nil {
			return 0, nil, err
		}
		if !isValidSig(binary.BigEndian.Uint32(sigBuf[:])) {
			return 0, nil, fmt.Errorf("os2pack: bad member signature at %d", pos)
		}
		cur := pos + 4
		var dt [5]byte
		if _, err := r.ReadAt(dt[:], cur); err != nil {
			return 0, nil, err
		}
		dosDate := binary.LittleEndian.Uint16(dt[0:2])
		dosTime := binary.LittleEndian.Uint16(dt[2:4])
		modTime := archtime.FromDOSParts(dosDate, dosTime)
		cur += 5 // 4B DOS DT + 1B attrs

		var eaPos, origLen, nextPos int64
		origLenKnown := false
		var name string

		switch fmtCode {
		case 0x1400, 0x0a14:
			cur++
			if cur+13 > size {
				return 0, nil, fmt.Errorf("os2pack: truncated fixed filename")
			}
			var fn [13]byte
			if _, err := r.ReadAt(fn[:], cur); err != nil {
				return 0, nil, err
			}
			var err error
			name, err = archiveutil.CleanName(fn[:])
			if err != nil {
				return 0, nil, fmt.Errorf("os2pack: %w", err)
			}
			cur += 13

		case 0xffff:
			cur += 6
			maxScan := int64(260)
			if size-cur < maxScan {
				maxScan = size - cur
			}
			if maxScan <= 0 {
				return 0, nil, fmt.Errorf("os2pack: truncated filename")
			}
			fnBuf, err := archiveutil.ReadSlice(r, size, cur, maxScan)
			if err != nil {
				return 0, nil, err
			}
			nul := bytes.IndexByte(fnBuf, 0)
			if nul < 0 {
				return 0, nil, fmt.Errorf("os2pack: unterminated filename")
			}
			name, err = archiveutil.CleanName(fnBuf[:nul])
			if err != nil {
				return 0, nil, fmt.Errorf("os2pack: %w", err)
			}
			cur += int64(nul + 1)

		case 0xfffe, 0xfffd:
			cur += 3
			if cur+14 > size {
				return 0, nil, fmt.Errorf("os2pack: truncated extended header")
			}
			var ext [12]byte
			if _, err := r.ReadAt(ext[:], cur); err != nil {
				return 0, nil, err
			}
			eaPos = int64(binary.LittleEndian.Uint32(ext[0:4]))
			origLen = int64(binary.LittleEndian.Uint32(ext[4:8]))
			nextPos = int64(binary.LittleEndian.Uint32(ext[8:12]))
			cur += 12
			if fmtCode == 0xfffd {
				if cur+15 > size {
					return 0, nil, fmt.Errorf("os2pack: truncated FTCOMP header")
				}
				var ft [15]byte
				if _, err := r.ReadAt(ft[:], cur); err != nil {
					return 0, nil, err
				}
				if !bytes.Equal(ft[:6], []byte("FTCOMP")) {
					return 0, nil, fmt.Errorf("os2pack: missing FTCOMP signature")
				}
				cur += 15 // "FTCOMP\0"(7) + unk2(2) + unk3(2) + eaOrigLen(4)
				origLenKnown = true
			} else if origLen != 1 {
				origLenKnown = true
			} else {
				origLen = 0
			}
			if cur+2 > size {
				return 0, nil, fmt.Errorf("os2pack: truncated filename length")
			}
			var fnLenBuf [2]byte
			if _, err := r.ReadAt(fnLenBuf[:], cur); err != nil {
				return 0, nil, err
			}
			fnLen := int64(binary.LittleEndian.Uint16(fnLenBuf[:]))
			cur += 2
			if fnLen <= 0 || fnLen > 512 || cur+fnLen > size {
				return 0, nil, fmt.Errorf("os2pack: invalid filename length %d", fnLen)
			}
			fnBuf, err := archiveutil.ReadSlice(r, size, cur, fnLen)
			if err != nil {
				return 0, nil, err
			}
			name, err = archiveutil.CleanName(fnBuf)
			if err != nil {
				return 0, nil, fmt.Errorf("os2pack: %w", err)
			}
			cur += fnLen

		default:
			return 0, nil, fmt.Errorf("os2pack: unsupported format code 0x%04x", fmtCode)
		}

		memberEnd := size
		if nextPos != 0 {
			if nextPos <= pos || nextPos > size {
				return 0, nil, fmt.Errorf("os2pack: invalid next member offset %d", nextPos)
			}
			memberEnd = nextPos
		}

		cmprEnd := memberEnd
		if eaPos != 0 {
			if eaPos < cur || eaPos > memberEnd {
				return 0, nil, fmt.Errorf("os2pack: invalid EA offset %d", eaPos)
			}
			cmprEnd = eaPos
		}
		if cmprEnd < cur {
			return 0, nil, fmt.Errorf("os2pack: negative compressed length")
		}

		members = append(members, member{
			name:         name,
			cmprPos:      cur,
			cmprLen:      cmprEnd - cur,
			origLen:      origLen,
			origLenKnown: origLenKnown,
			modTime:      modTime,
		})
		if len(members) > maxMembers {
			return 0, nil, fmt.Errorf("os2pack: too many members")
		}
		if nextPos == 0 {
			break
		}
		pos = nextPos
	}
	return fmtCode, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	fmtCode, _, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("0x%04x", fmtCode),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	fmtCode, members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	meth := "IBM-LZW"
	if fmtCode == 0xfffd {
		meth = "FTCOMP"
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		sz := int64(-1)
		if m.origLenKnown {
			sz = m.origLen
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           sz,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         meth,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	fmtCode, members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	meth := "IBM-LZW"
	if fmtCode == 0xfffd {
		meth = "FTCOMP"
	}
	for _, m := range members {
		if m.origLenKnown {
			if _, err := archiveutil.CheckOutputSize(m.origLen, 0); err != nil {
				return fmt.Errorf("os2pack: %s: %w", m.name, err)
			}
		}
		comp, err := archiveutil.ReadSlice(r, size, m.cmprPos, m.cmprLen)
		if err != nil {
			return fmt.Errorf("os2pack: %s: %w", m.name, err)
		}
		var out []byte
		if fmtCode == 0xfffd {
			out, err = decodeFTCOMP(comp, m.origLen)
		} else {
			out, err = decodeIBMLZW(comp, m.origLen, m.origLenKnown)
		}
		if err != nil {
			return fmt.Errorf("os2pack: %s: %w", m.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         meth,
		}, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

// decodeIBMLZW implements IBM OS/2 PACK 12-bit LRU-evicted LZW decompression.
func decodeIBMLZW(src []byte, expectedLen int64, lenKnown bool) ([]byte, error) {
	var older [lzwMaxTable]uint16
	var newer [lzwMaxTable]uint16
	var charlink [lzwMaxTable]uint16
	var usecount [lzwMaxTable]int
	var strSize [lzwMaxTable]int
	var valFirst [lzwMaxTable]byte
	var value [lzwMaxTable]byte
	var valBuf [lzwMaxTable]byte

	for code := uint16(1); code <= 256; code++ {
		valFirst[code] = byte(code - 1)
		value[code] = byte(code - 1)
		strSize[code] = 1
		usecount[code] = 1
	}
	for code := uint16(257); code <= 4095; code++ {
		if code < 4095 {
			newer[code] = code + 1
		}
		if code > 257 {
			older[code] = code - 1
		}
	}
	oldest := uint16(257)
	newest := uint16(4095)

	addMRU := func(tcode uint16) {
		newer[newest] = tcode
		older[tcode] = newest
		newer[tcode] = 0
		newest = tcode
	}
	unlinkCode := func(tcode uint16) {
		tn := newer[tcode]
		to := older[tcode]
		if tcode == newest {
			newest = to
		} else {
			older[tn] = to
		}
		if tcode == oldest {
			oldest = tn
		} else {
			newer[to] = tn
		}
		older[tcode] = 0
		newer[tcode] = 0
	}
	getLRU := func() uint16 {
		tcode := oldest
		xcode := charlink[tcode]
		unlinkCode(tcode)
		if xcode != 0 {
			usecount[xcode]--
			if usecount[xcode] == 0 {
				addMRU(xcode)
			}
		}
		return tcode
	}
	reserveEntry := func(tcode uint16) {
		if usecount[tcode] > 0 {
			usecount[tcode]++
		} else {
			unlinkCode(tcode)
			usecount[tcode] = 1
		}
	}

	var out []byte
	if lenKnown && expectedLen > 0 {
		capHint, err := archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, err
		}
		out = make([]byte, 0, capHint)
	}

	pos := 0
	odd := true
	var hold uint16
	nextCode := func() (uint16, bool) {
		if odd {
			if pos+2 > len(src) {
				return 0, false
			}
			b0 := uint16(src[pos])
			b1 := uint16(src[pos+1])
			pos += 2
			hold = b1
			odd = false
			return (b0 << 4) | (b1 >> 4), true
		}
		if pos >= len(src) {
			return 0, false
		}
		b := uint16(src[pos])
		pos++
		code := ((hold & 0x0f) << 8) | b
		hold = 0
		odd = true
		return code, true
	}

	var oldCode uint16
	for {
		newCode, ok := nextCode()
		if !ok || newCode == 0 {
			break
		}
		if oldCode > 0 {
			lru := getLRU()
			if lru == 0 || strSize[oldCode] < 1 || strSize[oldCode]+1 > lzwMaxTable {
				return nil, fmt.Errorf("invalid IBM-LZW state")
			}
			tcode := newCode
			if newCode == lru {
				tcode = oldCode
			}
			if strSize[tcode] < 1 {
				return nil, fmt.Errorf("undefined IBM-LZW code %d", newCode)
			}
			valFirst[lru] = valFirst[oldCode]
			value[lru] = valFirst[tcode]
			strSize[lru] = strSize[oldCode] + 1
			charlink[lru] = oldCode
			reserveEntry(oldCode)
			usecount[lru] = 0
			addMRU(lru)
		}

		sz := strSize[newCode]
		if sz < 1 || sz > lzwMaxTable-256 {
			return nil, fmt.Errorf("invalid IBM-LZW string length %d for code %d", sz, newCode)
		}
		valPos := lzwMaxTable
		cur := newCode
		for i := 0; i < sz; i++ {
			if cur < 1 || cur >= lzwMaxTable || strSize[cur] != sz-i {
				return nil, fmt.Errorf("corrupt IBM-LZW chain at code %d", cur)
			}
			valPos--
			valBuf[valPos] = value[cur]
			cur = charlink[cur]
		}
		out = append(out, valBuf[valPos:]...)
		if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
			return nil, err
		}
		oldCode = newCode
	}
	return out, nil
}

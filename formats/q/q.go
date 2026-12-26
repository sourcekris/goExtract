package q

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements David Stafford's Quantum (.q) archive extraction
// (LZ77 + 7-model adaptive arithmetic coding).
type Format struct{}

func (f *Format) ID() string           { return "q" }
func (f *Format) Name() string         { return "Quantum Archive (Q)" }
func (f *Format) Extensions() []string { return []string{"q"} }
func (f *Format) Headerless() bool     { return false }

var positionBase = [42]uint32{
	0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384,
	512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576,
	32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216, 524288,
	786432, 1048576, 1572864,
}

var positionExtra = [42]int{
	0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9,
	10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18,
	19, 19,
}

var lengthBase = [27]int{
	0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62,
	78, 94, 110, 126, 158, 190, 222, 254,
}

var lengthExtra = [27]int{
	0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5,
	5, 5, 5, 0,
}

type qFile struct {
	name    string
	comment string
	size    uint32
	modTime time.Time
}

type qArchive struct {
	majorVer   byte
	minorVer   byte
	windowBits byte
	compFlags  byte
	files      []qFile
	dataOffset int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseArchive(r, size)
	if err != nil || len(arc.files) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("v%d.%02d", arc.majorVer, arc.minorVer),
	}
}

func readVarString(r io.ReaderAt, size int64, pos *int64) (string, error) {
	if *pos >= size {
		return "", errors.New("q: truncated string length")
	}
	var b0 [1]byte
	if _, err := r.ReadAt(b0[:], *pos); err != nil {
		return "", err
	}
	*pos++
	var n int64
	if b0[0] < 128 {
		n = int64(b0[0])
	} else {
		if *pos >= size {
			return "", errors.New("q: truncated 2-byte string length")
		}
		var b1 [1]byte
		if _, err := r.ReadAt(b1[:], *pos); err != nil {
			return "", err
		}
		*pos++
		n = (int64(b0[0]&0x7f) << 8) | int64(b1[0])
	}
	if *pos+n > size {
		return "", errors.New("q: string exceeds archive bounds")
	}
	if n == 0 {
		return "", nil
	}
	buf := make([]byte, int(n))
	if _, err := r.ReadAt(buf, *pos); err != nil {
		return "", err
	}
	*pos += n
	return string(buf), nil
}

func parseArchive(r io.ReaderAt, size int64) (*qArchive, error) {
	if size < 16 {
		return nil, fmt.Errorf("q: archive too small (%d bytes)", size)
	}
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 'D' || hdr[1] != 'S' {
		return nil, fmt.Errorf("q: invalid signature %q", hdr[0:2])
	}
	majorVer := hdr[2]
	minorVer := hdr[3]
	if majorVer > 2 {
		return nil, fmt.Errorf("q: unsupported version %d.%d", majorVer, minorVer)
	}
	numFiles := int(binary.LittleEndian.Uint16(hdr[4:6]))
	windowBits := hdr[6]
	compFlags := hdr[7]
	if numFiles == 0 || windowBits < 10 || windowBits > 21 {
		return nil, fmt.Errorf("q: invalid header parameters (files=%d, windowBits=%d)", numFiles, windowBits)
	}
	// Each file entry requires at least 11 bytes (1B name len + >=1B name + 1B comment len + 8B metadata).
	if int64(numFiles)*11 > size-8 {
		return nil, fmt.Errorf("q: file count %d exceeds archive bounds", numFiles)
	}

	pos := int64(8)
	files := make([]qFile, 0, numFiles)
	var meta [8]byte
	for i := 0; i < numFiles; i++ {
		name, err := readVarString(r, size, &pos)
		if err != nil {
			return nil, fmt.Errorf("q: entry %d name: %w", i, err)
		}
		if name == "" {
			return nil, fmt.Errorf("q: entry %d empty filename", i)
		}
		for _, c := range []byte(name) {
			if c < 0x20 || c > 0x7e {
				return nil, fmt.Errorf("q: entry %d non-printable filename byte 0x%02x", i, c)
			}
		}
		comment, err := readVarString(r, size, &pos)
		if err != nil {
			return nil, fmt.Errorf("q: entry %d comment: %w", i, err)
		}
		if pos+8 > size {
			return nil, fmt.Errorf("q: entry %d truncated metadata", i)
		}
		if _, err := r.ReadAt(meta[:], pos); err != nil {
			return nil, err
		}
		fsize := binary.LittleEndian.Uint32(meta[0:4])
		dosTime := binary.LittleEndian.Uint16(meta[4:6])
		dosDate := binary.LittleEndian.Uint16(meta[6:8])
		pos += 8

		files = append(files, qFile{
			name:    strings.ReplaceAll(name, "\\", "/"),
			comment: comment,
			size:    fsize,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
		})
	}

	if pos > size {
		return nil, errors.New("q: header extends past EOF")
	}

	return &qArchive{
		majorVer:   majorVer,
		minorVer:   minorVer,
		windowBits: windowBits,
		compFlags:  compFlags,
		files:      files,
		dataOffset: pos,
	}, nil
}

// --- Quantum arithmetic-coded LZ77 decompressor ---

type modelSym struct {
	sym     uint16
	cumfreq uint16
}

type qModel struct {
	shiftLeft int
	entries   int
	syms      []modelSym
}

func newQModel(start uint16, length int) *qModel {
	syms := make([]modelSym, length+1)
	for i := 0; i <= length; i++ {
		syms[i] = modelSym{
			sym:     start + uint16(i),
			cumfreq: uint16(length - i),
		}
	}
	return &qModel{
		shiftLeft: 4,
		entries:   length,
		syms:      syms,
	}
}

func (m *qModel) update() {
	m.shiftLeft--
	if m.shiftLeft > 0 {
		for i := m.entries - 1; i >= 0; i-- {
			m.syms[i].cumfreq >>= 1
			if m.syms[i].cumfreq <= m.syms[i+1].cumfreq {
				m.syms[i].cumfreq = m.syms[i+1].cumfreq + 1
			}
		}
		return
	}
	m.shiftLeft = 50
	for i := 0; i < m.entries; i++ {
		m.syms[i].cumfreq -= m.syms[i+1].cumfreq
		m.syms[i].cumfreq++
		m.syms[i].cumfreq >>= 1
	}
	for i := 0; i+1 < m.entries; i++ {
		for j := i + 1; j < m.entries; j++ {
			if m.syms[i].cumfreq < m.syms[j].cumfreq {
				m.syms[i], m.syms[j] = m.syms[j], m.syms[i]
			}
		}
	}
	for i := m.entries - 1; i >= 0; i-- {
		m.syms[i].cumfreq += m.syms[i+1].cumfreq
	}
}

type qBitReader struct {
	data     []byte
	pos      int
	bitBuf   uint32
	bitsLeft int
	overrun  int
}

func (b *qBitReader) fill() {
	var b0, b1 byte
	if b.pos < len(b.data) {
		b0 = b.data[b.pos]
		b.pos++
	} else {
		b.overrun++
	}
	if b.pos < len(b.data) {
		b1 = b.data[b.pos]
		b.pos++
	} else {
		b.overrun++
	}
	word := (uint32(b0) << 8) | uint32(b1)
	b.bitBuf |= word << uint(16-b.bitsLeft)
	b.bitsLeft += 16
}

func (b *qBitReader) ensureBits(n int) {
	for b.bitsLeft < n {
		b.fill()
	}
}

func (b *qBitReader) peekBits(n int) uint32 {
	return b.bitBuf >> uint(32-n)
}

func (b *qBitReader) removeBits(n int) {
	b.bitBuf <<= uint(n)
	b.bitsLeft -= n
}

func (b *qBitReader) readBits(n int) uint32 {
	if n == 0 {
		return 0
	}
	b.ensureBits(n)
	v := b.peekBits(n)
	b.removeBits(n)
	return v
}

func (b *qBitReader) readManyBits(n int) uint32 {
	if n == 0 {
		return 0
	}
	var val uint32
	for n > 0 {
		if b.bitsLeft <= 16 {
			b.fill()
		}
		run := n
		if b.bitsLeft < run {
			run = b.bitsLeft
		}
		val = (val << uint(run)) | b.peekBits(run)
		b.removeBits(run)
		n -= run
	}
	return val
}

func decodeSymbol(m *qModel, bits *qBitReader, h, l, c *uint16) (uint16, error) {
	hVal := uint32(*h)
	lVal := uint32(*l)
	cVal := uint32(*c)

	rng := ((hVal - lVal) & 0xffff) + 1
	totalFreq := uint32(m.syms[0].cumfreq)
	if totalFreq == 0 || rng == 0 {
		return 0, errors.New("q: arithmetic coder zero frequency or range")
	}

	symf := (((((cVal - lVal) + 1) * totalFreq) - 1) / rng) & 0xffff

	i := 1
	for i < m.entries {
		if uint32(m.syms[i].cumfreq) <= symf {
			break
		}
		i++
	}
	sym := m.syms[i-1].sym

	rng2 := (hVal - lVal) + 1
	*h = uint16(lVal + ((uint32(m.syms[i-1].cumfreq) * rng2) / totalFreq) - 1)
	*l = uint16(lVal + ((uint32(m.syms[i].cumfreq) * rng2) / totalFreq))

	for j := i - 1; j >= 0; j-- {
		m.syms[j].cumfreq += 8
	}
	if m.syms[0].cumfreq > 3800 {
		m.update()
	}

	for {
		if (*l & 0x8000) != (*h & 0x8000) {
			if (*l&0x4000) != 0 && (*h&0x4000) == 0 {
				*c ^= 0x4000
				*l &= 0x3fff
				*h |= 0x4000
			} else {
				break
			}
		}
		*l <<= 1
		*h = (*h << 1) | 1
		bits.ensureBits(1)
		bit := bits.peekBits(1)
		bits.removeBits(1)
		*c = (*c << 1) | uint16(bit)
	}

	return sym, nil
}

func decompressQuantum(comp []byte, files []qFile, windowBits byte) ([][]byte, error) {
	winSize := 1 << uint(windowBits)
	winMask := winSize - 1
	window := make([]byte, winSize)
	winPos := 0

	slots := int(windowBits) * 2
	slots4 := slots
	if slots4 > 24 {
		slots4 = 24
	}
	slots5 := slots
	if slots5 > 36 {
		slots5 = 36
	}

	model0 := newQModel(0, 64)
	model1 := newQModel(64, 64)
	model2 := newQModel(128, 64)
	model3 := newQModel(192, 64)
	model4 := newQModel(0, slots4)
	model5 := newQModel(0, slots5)
	model6 := newQModel(0, slots)
	model6len := newQModel(0, 27)
	model7 := newQModel(0, 7)

	bits := &qBitReader{data: comp}
	var h uint16 = 0xffff
	var l uint16 = 0
	c := uint16(bits.readBits(16))

	const maxPaddingSlack = 64
	var totalOrig int64
	for _, fl := range files {
		totalOrig += int64(fl.size)
		if _, err := archiveutil.CheckOutputSize(totalOrig, 0); err != nil {
			return nil, fmt.Errorf("q: %w", err)
		}
	}
	results := make([][]byte, len(files))

	for fi, fl := range files {
		initCap, err := archiveutil.CheckOutputSize(int64(fl.size), 0)
		if err != nil {
			return nil, fmt.Errorf("q: %q: %w", fl.name, err)
		}
		out := make([]byte, 0, initCap)
		target := int(fl.size)

		for len(out) < target {
			if bits.overrun > maxPaddingSlack {
				return nil, fmt.Errorf("q: compressed stream exhausted while decoding %q", fl.name)
			}

			sel, err := decodeSymbol(model7, bits, &h, &l, &c)
			if err != nil {
				return nil, err
			}

			if sel < 4 {
				var m *qModel
				switch sel {
				case 0:
					m = model0
				case 1:
					m = model1
				case 2:
					m = model2
				default:
					m = model3
				}
				sym, err := decodeSymbol(m, bits, &h, &l, &c)
				if err != nil {
					return nil, err
				}
				b := byte(sym)
				window[winPos] = b
				winPos = (winPos + 1) & winMask
				out = append(out, b)
			} else {
				var offset, length int
				switch sel {
				case 4:
					sym, err := decodeSymbol(model4, bits, &h, &l, &c)
					if err != nil {
						return nil, err
					}
					if int(sym) >= len(positionBase) {
						return nil, fmt.Errorf("q: invalid position slot %d", sym)
					}
					extra := bits.readManyBits(positionExtra[sym])
					offset = int(positionBase[sym] + extra + 1)
					length = 3
				case 5:
					sym, err := decodeSymbol(model5, bits, &h, &l, &c)
					if err != nil {
						return nil, err
					}
					if int(sym) >= len(positionBase) {
						return nil, fmt.Errorf("q: invalid position slot %d", sym)
					}
					extra := bits.readManyBits(positionExtra[sym])
					offset = int(positionBase[sym] + extra + 1)
					length = 4
				case 6:
					lsym, err := decodeSymbol(model6len, bits, &h, &l, &c)
					if err != nil {
						return nil, err
					}
					if int(lsym) >= len(lengthBase) {
						return nil, fmt.Errorf("q: invalid length slot %d", lsym)
					}
					lextra := bits.readManyBits(lengthExtra[lsym])
					length = lengthBase[lsym] + int(lextra) + 5

					psym, err := decodeSymbol(model6, bits, &h, &l, &c)
					if err != nil {
						return nil, err
					}
					if int(psym) >= len(positionBase) {
						return nil, fmt.Errorf("q: invalid position slot %d", psym)
					}
					pextra := bits.readManyBits(positionExtra[psym])
					offset = int(positionBase[psym] + pextra + 1)
				default:
					return nil, fmt.Errorf("q: invalid selector %d", sel)
				}

				src := (winPos + winSize - offset) & winMask
				toCopy := length
				if rem := target - len(out); toCopy > rem {
					toCopy = rem
				}
				for i := 0; i < toCopy; i++ {
					b := window[src]
					window[winPos] = b
					out = append(out, b)
					src = (src + 1) & winMask
					winPos = (winPos + 1) & winMask
				}
			}
		}

		results[fi] = out
		// Consume the 16-bit inter-file checksum between files.
		if fi < len(files)-1 {
			_ = bits.readBits(16)
		}
	}

	return results, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.files))
	for i, fl := range arc.files {
		out[i] = format.Entry{
			Name:    fl.name,
			Size:    int64(fl.size),
			ModTime: fl.modTime,
			Method:  fmt.Sprintf("Quantum (2^%d)", arc.windowBits),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	compLen := size - arc.dataOffset
	comp, err := archiveutil.ReadSlice(r, size, arc.dataOffset, compLen)
	if err != nil {
		return fmt.Errorf("q: read compressed stream: %w", err)
	}

	decoded, err := decompressQuantum(comp, arc.files, arc.windowBits)
	if err != nil {
		return err
	}

	method := fmt.Sprintf("Quantum (2^%d)", arc.windowBits)
	for i, fl := range arc.files {
		entry := format.Entry{
			Name:    fl.name,
			Size:    int64(len(decoded[i])),
			ModTime: fl.modTime,
			Method:  method,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(decoded[i])); err != nil {
			return err
		}
	}
	return nil
}

// Package diet implements extraction for Teddy Matsumoto's DIET compressed
// data files (v1.00, v1.02–1.20, v1.44–1.45) and COM files.
package diet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

var (
	sig9d89   = []byte{0x9d, 0x89}
	sigDLZ    = []byte("dlz")
	sigInt21  = []byte{0xb4, 0x4c, 0xcd, 0x21}
	sigOld    = []byte{0xfd, 0xf3, 0xa5, 0xfc, 0x8b, 0xf7, 0xbf, 0x00}
	sigEXELdr = []byte{0xfc, 0x06, 0x1e, 0x0e, 0x8c, 0xc8, 0x01, 0x06}
	sigEXEMov = []byte{
		0x8e, 0xdb, 0x8e, 0xc0, 0x33, 0xf6, 0x33, 0xff,
		0xb9, 0x08, 0x00, 0xf3, 0xa5, 0x4b, 0x48, 0x4a,
		0x79, 0xee, 0x8e, 0xc3, 0x8e, 0xd8, 0xbe,
	}
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for DIET compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "diet" }
func (f *Format) Name() string         { return "DIET Compressed File" }
func (f *Format) Extensions() []string { return []string{"diet", "dlz"} }
func (f *Format) Headerless() bool     { return false }

type dietHeader struct {
	variant      string
	isCOM        bool
	isEXE        bool
	dlzPosKnown  bool
	dlzPos       int64
	verifyCRCNow bool
	crcPos       int64
	cmprPos      int64
	cmprLen      int64
	cmprLenKnown bool
	origLen      int64
	origLenKnown bool
	crcReported  uint16
	flags1       byte
}

func parseHeader(r io.ReaderAt, size int64) (*dietHeader, error) {
	if size < 10 {
		return nil, fmt.Errorf("diet: file too short")
	}
	peekLen := int64(80)
	if size < peekLen {
		peekLen = size
	}
	buf := make([]byte, peekLen)
	if _, err := r.ReadAt(buf, 0); err != nil {
		return nil, err
	}

	h := &dietHeader{}
	switch {
	case buf[0] == 0xb4 && len(buf) >= 9 && bytes.Equal(buf[0:4], sigInt21) && bytes.Equal(buf[4:6], sig9d89):
		if bytes.Equal(buf[6:9], sigDLZ) {
			h.variant = "data-v1.44"
			h.dlzPosKnown = true
			h.dlzPos = 6
		} else {
			h.variant = "data-v1.00"
			h.crcPos = 6
			h.cmprPos = 8
			h.cmprLen = size - 8
			h.cmprLenKnown = true
		}
	case buf[0] == 0x9d && len(buf) >= 5 && bytes.Equal(buf[0:2], sig9d89) && bytes.Equal(buf[2:5], sigDLZ):
		h.variant = "data-v1.02"
		h.dlzPosKnown = true
		h.dlzPos = 2
	case buf[0] == 0xbe && len(buf) >= 46 && bytes.Equal(buf[17:25], sigOld) && bytes.Equal(buf[35:38], sigDLZ):
		h.variant = "com-v1.02"
		h.isCOM = true
		h.dlzPosKnown = true
		h.dlzPos = 35
	case buf[0] == 0xbe && len(buf) >= 46 && bytes.Equal(buf[17:25], sigOld) && buf[32] == 0xe9:
		// Disguised DIET v1.02-1.20 COM (no literal "dlz" tag at 35..37); validate CRC-16 in parseHeader.
		h.variant = "com-v1.02"
		h.isCOM = true
		h.dlzPosKnown = true
		h.dlzPos = 35
		h.verifyCRCNow = true
	case buf[0] == 0xbf && len(buf) >= 37 && bytes.Equal(buf[17:25], sigOld):
		h.variant = "com-v1.00"
		h.isCOM = true
		h.crcPos = 35
		h.cmprPos = 37
	case buf[0] == 0xf9 && len(buf) >= 68 && bytes.Equal(buf[10:12], sig9d89) && bytes.Equal(buf[65:68], sigDLZ):
		h.variant = "com-v1.44"
		h.isCOM = true
		h.dlzPosKnown = true
		h.dlzPos = 65
	case buf[0] == 'M' && buf[1] == 'Z' && size >= 128:
		// Do not claim Disk Express self-extracting executables, which wrap an
		// "AS" disk image overlay behind a DIET-compressed DOS stub.
		lastPage := int64(binary.LittleEndian.Uint16(buf[2:4]))
		pages := int64(binary.LittleEndian.Uint16(buf[4:6]))
		if pages > 0 && lastPage <= 512 {
			endDOS := pages * 512
			if lastPage != 0 {
				endDOS -= 512 - lastPage
			}
			if endDOS >= 64 && endDOS+4+514 <= size {
				var ov [12]byte
				if _, err := r.ReadAt(ov[:], endDOS+4); err == nil &&
					ov[0] == 'A' && ov[1] == 'S' && (ov[2] == 1 || ov[2] == 2) &&
					(ov[4] == ' ' || ov[4] == 'A' || ov[4] == 'a') {
					return nil, fmt.Errorf("diet: Disk Express SFX overlay present")
				}
			}
		}
		hdrPar := int64(binary.LittleEndian.Uint16(buf[8:10]))
		ip := int64(binary.LittleEndian.Uint16(buf[20:22]))
		cs := int64(int16(binary.LittleEndian.Uint16(buf[22:24])))
		ep := hdrPar*16 + cs*16 + ip
		if ep < 28 || ep+55 > size {
			return nil, fmt.Errorf("diet: unrecognized MZ executable")
		}
		stubLen := int64(66)
		if ep+stubLen > size {
			stubLen = size - ep
		}
		stub := make([]byte, int(stubLen))
		if _, err := r.ReadAt(stub, ep); err != nil {
			return nil, err
		}
		if len(stub) < 55 || !bytes.Equal(stub[0:8], sigEXELdr) || !bytes.Equal(stub[20:43], sigEXEMov) {
			return nil, fmt.Errorf("diet: unrecognized MZ executable")
		}
		h.isEXE = true
		if len(stub) >= 66 && bytes.Equal(stub[55:58], sigDLZ) {
			h.variant = "exe-v1.02"
			h.dlzPosKnown = true
			h.dlzPos = ep + 55
		} else {
			h.variant = "exe-v1.00"
			h.cmprPos = ep + 55
		}
	default:
		return nil, fmt.Errorf("diet: unrecognized signature")
	}

	if h.dlzPosKnown {
		if h.dlzPos+11 > size {
			return nil, fmt.Errorf("diet: truncated dlz header")
		}
		var dlz [11]byte
		if _, err := r.ReadAt(dlz[:], h.dlzPos); err != nil {
			return nil, err
		}
		h.flags1 = dlz[3] & 0xf0
		if h.flags1&0x80 != 0 {
			return nil, fmt.Errorf("diet: multi-block DIET files are not supported")
		}
		h.cmprLen = (int64(dlz[3]&0x0f) << 16) | int64(binary.LittleEndian.Uint16(dlz[4:6]))
		h.cmprLenKnown = true
		h.crcPos = h.dlzPos + 6
		h.crcReported = binary.LittleEndian.Uint16(dlz[6:8])
		h.origLen = (int64(dlz[8]&0xfc) << 14) | int64(binary.LittleEndian.Uint16(dlz[9:11]))
		h.origLenKnown = true
		h.cmprPos = h.dlzPos + 11
	} else if !h.isEXE {
		var crcBuf [2]byte
		if _, err := r.ReadAt(crcBuf[:], h.crcPos); err != nil {
			return nil, err
		}
		h.crcReported = binary.LittleEndian.Uint16(crcBuf[:])
	}

	if h.cmprPos > size {
		return nil, fmt.Errorf("diet: compressed data offset %d exceeds size %d", h.cmprPos, size)
	}
	if h.cmprLenKnown && h.cmprPos+h.cmprLen > size {
		return nil, fmt.Errorf("diet: compressed data exceeds archive size")
	}
	if h.verifyCRCNow {
		if h.cmprLen == 0 {
			return nil, fmt.Errorf("diet: empty disguised COM payload")
		}
		comp, err := archiveutil.ReadSlice(r, size, h.cmprPos, h.cmprLen)
		if err != nil {
			return nil, err
		}
		if crc16.ChecksumARC(comp) != h.crcReported {
			return nil, fmt.Errorf("diet: disguised COM CRC-16 mismatch")
		}
	}
	return h, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: h.variant}
}

func outputName(h *dietHeader, origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		if h.isCOM {
			return "unpacked.com"
		}
		return "unpacked.bin"
	}
	lower := strings.ToLower(base)
	for _, suf := range []string{".diet", ".dlz"} {
		if strings.HasSuffix(lower, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	origSz := int64(-1)
	if h.origLenKnown {
		origSz = h.origLen
	}
	cSz := size - h.cmprPos
	if h.cmprLenKnown {
		cSz = h.cmprLen
	}
	return []format.Entry{{
		Name:           outputName(h, opts.OriginalName),
		Size:           origSz,
		CompressedSize: cSz,
		Method:         "DIET-" + h.variant,
		CRC:            uint32(h.crcReported),
		HasCRC:         h.cmprLenKnown,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if h.origLenKnown {
		if _, err := archiveutil.CheckOutputSize(h.origLen, 0); err != nil {
			return fmt.Errorf("diet: %w", err)
		}
	}
	readLen := size - h.cmprPos
	if h.cmprLenKnown {
		readLen = h.cmprLen
	}
	comp, err := archiveutil.ReadSlice(r, size, h.cmprPos, readLen)
	if err != nil {
		return fmt.Errorf("diet: read payload: %w", err)
	}
	if h.cmprLenKnown {
		if got := crc16.ChecksumARC(comp); got != h.crcReported {
			return fmt.Errorf("diet: compressed CRC-16 mismatch (got 0x%04x, want 0x%04x)", got, h.crcReported)
		}
	}

	out, err := decompressDIET(comp, h.origLen, h.origLenKnown, h.isEXE)
	if err != nil {
		return err
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(h, opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: int64(len(comp)),
		Method:         "DIET-" + h.variant,
		CRC:            uint32(h.crcReported),
		HasCRC:         h.cmprLenKnown,
	}, bytes.NewReader(out))
}

type dietReader struct {
	data   []byte
	pos    int
	bitbuf uint32
	nbits  int
	err    error
}

func (d *dietReader) fill16() {
	if d.err != nil {
		return
	}
	if d.pos+2 > len(d.data) {
		d.err = io.ErrUnexpectedEOF
		return
	}
	b0 := uint32(d.data[d.pos])
	b1 := uint32(d.data[d.pos+1])
	d.pos += 2
	d.bitbuf = b0 | (b1 << 8)
	d.nbits = 16
}

// getBit matches DIET's 16-bit flag word refill semantics: if the bit buffer is
// emptied after popping a bit, it immediately fetches the next 16-bit word before
// the caller reads any interleaved literal/offset byte.
func (d *dietReader) getBit() byte {
	if d.err != nil {
		return 0
	}
	if d.nbits == 0 {
		d.fill16()
		if d.err != nil {
			return 0
		}
	}
	v := byte(d.bitbuf & 1)
	d.bitbuf >>= 1
	d.nbits--
	if d.nbits == 0 {
		d.fill16()
	}
	return v
}

func (d *dietReader) getByte() byte {
	if d.err != nil {
		return 0
	}
	if d.pos >= len(d.data) {
		d.err = io.ErrUnexpectedEOF
		return 0
	}
	b := d.data[d.pos]
	d.pos++
	return b
}

func (d *dietReader) readMatchLen() int {
	for nbits := 1; nbits <= 4; nbits++ {
		if d.getBit() != 0 {
			return 2 + nbits
		}
	}
	x1 := d.getBit()
	x2 := d.getBit()
	if x1 == 1 {
		return 7 + int(x2)
	}
	if x2 == 0 {
		x3 := int(d.getBit())
		x4 := int(d.getBit())
		x5 := int(d.getBit())
		return 9 + 4*x3 + 2*x4 + x5
	}
	return 17 + int(d.getByte())
}

func decompressDIET(src []byte, expectedLen int64, lenKnown, allowSegRefresh bool) ([]byte, error) {
	const winSize = 8192
	const winMask = winSize - 1
	var win [winSize]byte
	curPos := 0

	var out []byte
	if lenKnown && expectedLen > 0 {
		capHint, err := archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, fmt.Errorf("diet: %w", err)
		}
		out = make([]byte, 0, capHint)
	}

	dr := &dietReader{data: src}
	for {
		if dr.err != nil {
			return nil, fmt.Errorf("diet: decode error: %w", dr.err)
		}
		x1 := dr.getBit()
		if dr.err != nil {
			return nil, fmt.Errorf("diet: decode error: %w", dr.err)
		}
		if x1 != 0 {
			b := dr.getByte()
			if dr.err != nil {
				return nil, fmt.Errorf("diet: truncated literal: %w", dr.err)
			}
			win[curPos] = b
			curPos = (curPos + 1) & winMask
			out = append(out, b)
			if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
				return nil, fmt.Errorf("diet: %w", err)
			}
			continue
		}

		x2 := dr.getBit()
		v := dr.getByte()
		if dr.err != nil {
			return nil, fmt.Errorf("diet: truncated match: %w", dr.err)
		}

		var matchDist int // 0-based (distance = matchDist + 1)
		var matchLen int
		if x2 == 0 {
			a1 := dr.getBit()
			if a1 != 0 {
				matchLen = 2
				a2 := int(dr.getBit())
				a3 := int(dr.getBit())
				a4 := int(dr.getBit())
				matchDist = 2303 - (1024*a2 + 512*a3 + 256*a4 + int(v))
			} else if v != 0xff {
				matchLen = 2
				matchDist = 0xff - int(v)
			} else {
				a2 := dr.getBit()
				if a2 == 0 {
					// Stop code: 00 [FF] 00
					break
				}
				if allowSegRefresh {
					// Segment refresh (00 [FF] 01) resets 16-bit DOS segment registers;
					// it is a no-op in a flat buffer.
					continue
				}
				return nil, fmt.Errorf("diet: unsupported segment refresh code in non-EXE stream")
			}
		} else {
			a1 := int(dr.getBit())
			a2 := dr.getBit()
			if a2 != 0 {
				matchDist = 511 - (256*a1 + int(v))
			} else {
				a3 := dr.getBit()
				if a3 != 0 {
					matchDist = 1023 - (256*a1 + int(v))
				} else {
					a4 := int(dr.getBit())
					a5 := dr.getBit()
					if a5 != 0 {
						matchDist = 2047 - (512*a1 + 256*a4 + int(v))
					} else {
						a6 := int(dr.getBit())
						a7 := dr.getBit()
						if a7 != 0 {
							matchDist = 4095 - (1024*a1 + 512*a4 + 256*a6 + int(v))
						} else {
							a8 := int(dr.getBit())
							matchDist = 8191 - (2048*a1 + 1024*a4 + 512*a6 + 256*a8 + int(v))
						}
					}
				}
			}
			matchLen = dr.readMatchLen()
		}
		if dr.err != nil {
			return nil, fmt.Errorf("diet: truncated match data: %w", dr.err)
		}
		dist := matchDist + 1
		if dist <= 0 || dist > len(out) || matchLen > dist {
			return nil, fmt.Errorf("diet: invalid match dist=%d len=%d at output %d", dist, matchLen, len(out))
		}
		srcPos := (curPos - dist) & winMask
		for k := 0; k < matchLen; k++ {
			b := win[(srcPos+k)&winMask]
			win[curPos] = b
			curPos = (curPos + 1) & winMask
			out = append(out, b)
		}
		if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
			return nil, fmt.Errorf("diet: %w", err)
		}
	}
	return out, nil
}

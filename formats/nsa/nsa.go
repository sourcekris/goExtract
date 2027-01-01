// Package nsa implements native extraction for NScripter (.nsa) archives,
// supporting all 4 compression methods: Store (0), SPB 24-bit BMP image codec (1),
// 256-byte ring LZSS (2), and Bzip2 (4).
package nsa

import (
	"bytes"
	"compress/bzip2"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	methodNone  = 0
	methodSPB   = 1
	methodLZSS  = 2
	methodBzip2 = 4

	maxMembers  = 65535
	maxDirBytes = 16 << 20
)

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "nsa" }
func (f *Format) Name() string         { return "NScripter NSA Archive" }
func (f *Format) Extensions() []string { return []string{"nsa"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name     string
	method   byte
	dataOff  int64
	compSize int64
	origSize int64
}

func methodName(m byte) string {
	switch m {
	case methodNone:
		return "Store"
	case methodSPB:
		return "SPB"
	case methodLZSS:
		return "LZSS"
	case methodBzip2:
		return "Bzip2"
	default:
		return fmt.Sprintf("method-%d", m)
	}
}

func isValidMethod(m byte) bool {
	return m == methodNone || m == methodSPB || m == methodLZSS || m == methodBzip2
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 16 {
		return nil, errors.New("nsa: file too short")
	}
	var head [8]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}

	pos := int64(0)
	numFiles := int(binary.BigEndian.Uint16(head[0:2]))
	pos = 2
	if numFiles == 0 {
		numFiles = int(binary.BigEndian.Uint16(head[2:4]))
		pos = 4
	}
	if numFiles == 0 || numFiles > maxMembers {
		return nil, errors.New("nsa: invalid member count")
	}
	baseOff := int64(binary.BigEndian.Uint32(head[pos : pos+4]))
	pos += 4
	if baseOff <= pos || baseOff > size || baseOff-pos > maxDirBytes {
		return nil, errors.New("nsa: invalid base data offset")
	}

	// Directory sits cleanly in [pos, baseOff). Checking exact termination at baseOff
	// gives strong content-based identification without relying on filenames.
	dirBuf, err := archiveutil.ReadSlice(r, size, pos, baseOff-pos)
	if err != nil {
		return nil, err
	}

	members := make([]member, 0, numFiles)
	off := 0
	for i := 0; i < numFiles; i++ {
		nulRel := bytes.IndexByte(dirBuf[off:], 0)
		if nulRel <= 0 || nulRel > 512 {
			return nil, fmt.Errorf("nsa: invalid filename at entry %d", i)
		}
		rawName := dirBuf[off : off+nulRel]
		for _, b := range rawName {
			if b < 0x20 || b == 0x7F {
				return nil, fmt.Errorf("nsa: non-printable filename byte at entry %d", i)
			}
		}
		off += nulRel + 1
		if off+13 > len(dirBuf) {
			return nil, fmt.Errorf("nsa: truncated directory entry %d", i)
		}
		meth := dirBuf[off]
		if !isValidMethod(meth) {
			return nil, fmt.Errorf("nsa: invalid compression method %d at entry %d", meth, i)
		}
		relOff := int64(binary.BigEndian.Uint32(dirBuf[off+1 : off+5]))
		compSize := int64(binary.BigEndian.Uint32(dirBuf[off+5 : off+9]))
		origSize := int64(binary.BigEndian.Uint32(dirBuf[off+9 : off+13]))
		off += 13

		absOff := baseOff + relOff
		if absOff < baseOff {
			return nil, fmt.Errorf("nsa: member %d offset overflow", i)
		}
		if meth == methodNone && compSize != origSize {
			return nil, fmt.Errorf("nsa: stored member %d size mismatch (%d != %d)", i, compSize, origSize)
		}
		cleanName, err := archiveutil.CleanName(rawName)
		if err != nil {
			return nil, fmt.Errorf("nsa: member %d invalid path: %w", i, err)
		}
		members = append(members, member{
			name:     cleanName,
			method:   meth,
			dataOff:  absOff,
			compSize: compSize,
			origSize: origSize,
		})
	}
	if off != len(dirBuf) {
		return nil, fmt.Errorf("nsa: directory length mismatch (%d != %d)", off, len(dirBuf))
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "NSA",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			Method:         methodName(m.method),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.origSize > 0 {
			if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
				return fmt.Errorf("nsa: %s: %w", m.name, err)
			}
		}
		comp, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
		if err != nil {
			return fmt.Errorf("nsa: %s: %w", m.name, err)
		}

		var out []byte
		switch m.method {
		case methodNone:
			out = comp
		case methodSPB:
			out, err = decodeSPB(comp, m.origSize)
			if err != nil {
				return fmt.Errorf("nsa: %s: decode SPB: %w", m.name, err)
			}
		case methodLZSS:
			out, err = decodeLZSS(comp, m.origSize)
			if err != nil {
				return fmt.Errorf("nsa: %s: decode LZSS: %w", m.name, err)
			}
		case methodBzip2:
			out, err = io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(comp)), m.origSize+1))
			if err != nil {
				return fmt.Errorf("nsa: %s: decode bzip2: %w", m.name, err)
			}
			if int64(len(out)) != m.origSize {
				return fmt.Errorf("nsa: %s: bzip2 size mismatch (%d != %d)", m.name, len(out), m.origSize)
			}
		default:
			return fmt.Errorf("nsa: %s: unsupported method %d", m.name, m.method)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.compSize,
			Method:         methodName(m.method),
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

type msbReader struct {
	src    []byte
	pos    int
	buf    uint32
	nbits  int
}

func (r *msbReader) readBits(n int) (int, bool) {
	for r.nbits < n {
		if r.pos >= len(r.src) {
			return 0, false
		}
		r.buf = (r.buf << 8) | uint32(r.src[r.pos])
		r.pos++
		r.nbits += 8
	}
	r.nbits -= n
	v := int((r.buf >> uint(r.nbits)) & ((uint32(1) << uint(n)) - 1))
	return v, true
}

// decodeLZSS decodes NSA method 2 (256-byte ring buffer, MSB-first flags,
// 8-bit ring position + 17 bias, 4-bit length + 2).
func decodeLZSS(src []byte, origSize int64) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	// XADNSALZSSHandle skips the first 2 bytes unless they equal 0xA1 0x53.
	start := 0
	if len(src) >= 2 && !(src[0] == 0xA1 && src[1] == 0x53) {
		start = 2
	}
	br := &msbReader{src: src[start:]}
	var ring [256]byte
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	pos := 0
	for int64(len(out)) < origSize {
		flag, ok := br.readBits(1)
		if !ok {
			return nil, io.ErrUnexpectedEOF
		}
		if flag == 1 {
			lit, ok := br.readBits(8)
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			b := byte(lit)
			ring[pos&0xFF] = b
			pos++
			out = append(out, b)
		} else {
			rawOff, ok := br.readBits(8)
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			rawLen, ok := br.readBits(4)
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			mOff := rawOff + 17
			mLen := rawLen + 2
			for i := 0; i < mLen && int64(len(out)) < origSize; i++ {
				b := ring[(mOff+i)&0xFF]
				ring[pos&0xFF] = b
				pos++
				out = append(out, b)
			}
		}
	}
	return out, nil
}

// decodeSPB decodes NSA method 1 (NScripter SPB 24-bit planar delta BMP codec).
func decodeSPB(src []byte, declaredLen int64) ([]byte, error) {
	if len(src) < 4 {
		return nil, errors.New("truncated SPB header")
	}
	width := int(binary.BigEndian.Uint16(src[0:2]))
	height := int(binary.BigEndian.Uint16(src[2:4]))
	if width <= 0 || height <= 0 || width > 32768 || height > 32768 {
		return nil, fmt.Errorf("invalid SPB dimensions %dx%d", width, height)
	}
	bytesPerRow := ((width * 3) + 3) &^ 3
	bmpSize := int64(54) + int64(bytesPerRow)*int64(height)
	if declaredLen > bmpSize {
		bmpSize = declaredLen
	}
	if _, err := archiveutil.CheckOutputSize(bmpSize, 0); err != nil {
		return nil, err
	}
	out, err := archiveutil.AllocOutput(bmpSize)
	if err != nil {
		return nil, err
	}

	// Standard 54-byte 24-bit BMP header.
	out[0] = 'B'
	out[1] = 'M'
	binary.LittleEndian.PutUint32(out[2:6], uint32(bmpSize))
	binary.LittleEndian.PutUint32(out[10:14], 54)
	binary.LittleEndian.PutUint32(out[14:18], 40)
	binary.LittleEndian.PutUint32(out[18:22], uint32(width))
	binary.LittleEndian.PutUint32(out[22:26], uint32(height))
	binary.LittleEndian.PutUint16(out[26:28], 1)
	binary.LittleEndian.PutUint16(out[28:30], 24)

	pixels := out[54:]
	totalPixels := width * height
	setPixel := func(channel, n int, val byte) {
		if n >= totalPixels {
			return
		}
		x := n % width
		y := n / width
		if y&1 != 0 {
			x = width - 1 - x
		}
		y = height - 1 - y
		pixels[channel+x*3+y*bytesPerRow] = val
	}

	br := &msbReader{src: src[4:]}
	for ch := 0; ch < 3; ch++ {
		n := 0
		v, ok := br.readBits(8)
		if !ok {
			break
		}
		val := byte(v)
		setPixel(ch, n, val)
		n++

		for n < totalPixels {
			nbits, ok := br.readBits(3)
			if !ok {
				break
			}
			if nbits == 0 {
				for i := 0; i < 4 && n < totalPixels; i++ {
					setPixel(ch, n, val)
					n++
				}
				continue
			}
			var mask int
			if nbits == 7 {
				b1, ok := br.readBits(1)
				if !ok {
					break
				}
				mask = b1 + 1
			} else {
				mask = nbits + 2
			}
			for i := 0; i < 4 && n < totalPixels; i++ {
				if mask == 8 {
					nv, ok := br.readBits(8)
					if !ok {
						n = totalPixels
						break
					}
					val = byte(nv)
				} else {
					t, ok := br.readBits(mask)
					if !ok {
						n = totalPixels
						break
					}
					if t&1 != 0 {
						val += byte((t >> 1) + 1)
					} else {
						val -= byte(t >> 1)
					}
				}
				setPixel(ch, n, val)
				n++
			}
		}
	}
	return out, nil
}

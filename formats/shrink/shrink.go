// Package shrink implements extraction for Amiga Shrink (Matthias Meixner's
// IFF "FORM....CDAF" archiver) supporting Store (method 0) and adaptive
// arithmetic+LZ77 DeShrink compression with CRC-16/ARC verification.
package shrink

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	cdafFileHdrSize = 30
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga Shrink (IFF-CDAF) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "shrink" }
func (f *Format) Name() string         { return "Amiga Shrink (IFF-CDAF)" }
func (f *Format) Extensions() []string { return []string{"shr"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name       string
	method     uint8
	origSize   int64
	compSize   int64
	crc16      uint16
	modTime    time.Time
	dataOff    int64
	deleted    bool
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 24 {
		return nil, fmt.Errorf("shrink: file too short")
	}
	var head [24]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != "FORM" || string(head[8:12]) != "CDAF" || string(head[12:16]) != "NAME" {
		return nil, fmt.Errorf("shrink: invalid FORM/CDAF/NAME header")
	}
	formLen := int64(binary.BigEndian.Uint32(head[4:8]))
	formEnd := 8 + formLen
	// Amiga Shrink writes formLen = fileSize - 4 instead of fileSize - 8.
	if formEnd > size && formEnd <= size+4 {
		formEnd = size
	}
	if formLen < 16 || formEnd > size || size-formEnd > 4 {
		return nil, fmt.Errorf("shrink: invalid FORM length %d (file size %d)", formLen, size)
	}
	nameLen := int64(binary.BigEndian.Uint32(head[16:20]))
	if nameLen < 6 || 20+nameLen > formEnd {
		return nil, fmt.Errorf("shrink: invalid NAME chunk length %d", nameLen)
	}
	if string(head[20:24]) != "shri" {
		return nil, fmt.Errorf("shrink: unsupported CDAF archiver")
	}
	nameChunk, err := archiveutil.ReadSlice(r, size, 20, nameLen)
	if err != nil {
		return nil, err
	}
	if string(nameChunk[:6]) != "shrink" {
		return nil, fmt.Errorf("shrink: unsupported CDAF archiver %q", string(nameChunk))
	}

	pos := 20 + ((nameLen + 1) &^ 1)
	var members []member
	var cf [cdafFileHdrSize]byte
	var ch [8]byte

	for pos < formEnd {
		if pos+cdafFileHdrSize > formEnd {
			return nil, fmt.Errorf("shrink: truncated FILE chunk at %d", pos)
		}
		if _, err := r.ReadAt(cf[:], pos); err != nil {
			return nil, err
		}
		if string(cf[0:4]) != "FILE" {
			return nil, fmt.Errorf("shrink: expected FILE chunk at %d, got %q", pos, string(cf[0:4]))
		}
		chunkSize := int64(binary.BigEndian.Uint32(cf[4:8]))
		if chunkSize < cdafFileHdrSize-8 {
			return nil, fmt.Errorf("shrink: invalid FILE chunk size %d", chunkSize)
		}
		pos += cdafFileHdrSize

		nameFieldLen := ((chunkSize - (cdafFileHdrSize - 8)) + 1) &^ 1
		if pos+nameFieldLen > formEnd {
			return nil, fmt.Errorf("shrink: truncated filename at %d", pos)
		}
		nameBytes, err := archiveutil.ReadSlice(r, size, pos, nameFieldLen)
		if err != nil {
			return nil, err
		}
		pos += nameFieldLen

		if pos+8 > formEnd {
			return nil, fmt.Errorf("shrink: missing chunk after FILE at %d", pos)
		}
		if _, err := r.ReadAt(ch[:], pos); err != nil {
			return nil, err
		}
		pos += 8

		// Skip optional NOTE comment chunk.
		if string(ch[0:4]) == "NOTE" {
			noteLen := int64(binary.BigEndian.Uint32(ch[4:8]))
			pos += (noteLen + 1) &^ 1
			if pos+8 > formEnd {
				return nil, fmt.Errorf("shrink: missing BODY after NOTE at %d", pos)
			}
			if _, err := r.ReadAt(ch[:], pos); err != nil {
				return nil, err
			}
			pos += 8
		}
		if string(ch[0:4]) != "BODY" {
			return nil, fmt.Errorf("shrink: expected BODY chunk at %d, got %q", pos-8, string(ch[0:4]))
		}
		bodyLen := int64(binary.BigEndian.Uint32(ch[4:8]))
		dataOff := pos
		paddedBody := (bodyLen + 1) &^ 1
		if dataOff+bodyLen > formEnd || dataOff+paddedBody > size {
			return nil, fmt.Errorf("shrink: BODY chunk exceeds archive bounds at %d", dataOff)
		}
		pos = dataOff + paddedBody

		method := cf[9]
		if method > 12 {
			return nil, fmt.Errorf("shrink: unsupported compression method %d", method)
		}
		origSize := int64(binary.BigEndian.Uint32(cf[14:18]))
		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return nil, err
		}
		rawName := string(bytes.TrimRight(nameBytes, "\x00"))
		clean, err := archiveutil.CleanName([]byte(rawName))
		if err != nil || clean == "" {
			return nil, fmt.Errorf("shrink: invalid member name %q", rawName)
		}

		var modTime time.Time
		year := 1900 + int(cf[18])
		month := time.Month(cf[19])
		day := int(cf[20])
		if month >= 1 && month <= 12 && day >= 1 && day <= 31 {
			modTime = time.Date(year, month, day, int(cf[21]), int(cf[22]), int(cf[23]), 0, time.UTC)
		}

		members = append(members, member{
			name:     clean,
			method:   method,
			origSize: origSize,
			compSize: bodyLen,
			crc16:    binary.BigEndian.Uint16(cf[24:26]),
			modTime:  modTime,
			dataOff:  dataOff,
			deleted:  cf[11] == 255,
		})
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("shrink: no FILE entries found")
	}
	return members, nil
}

// deShrink implements Amiga Shrink adaptive arithmetic+LZ77 decompression
// (ported from libxad IFF-CDAF.c DeShrink).
var shrinkData = [15]uint32{
	0x0000, 0x0004, 0x000c, 0x001c, 0x003c, 0x007c, 0x00fc, 0x01fc,
	0x03fc, 0x07fc, 0x0ffc, 0x1ffc, 0x3ffc, 0x7ffc, 0xfffc,
}

func deShrink(comp []byte, bits uint8, origSize int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	if bits == 0 || bits > 12 {
		return nil, fmt.Errorf("shrink: invalid window bits %d", bits)
	}
	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, err
	}

	inPos := 0
	getChar := func() uint32 {
		if inPos >= len(comp) {
			return 0
		}
		v := uint32(comp[inPos])
		inPos++
		return v
	}

	var data [1056]uint16
	var bitbuf uint32
	for i := 0; i < 4; i++ {
		bitbuf = (bitbuf << 8) | getChar()
	}
	bitcount := uint32(0x80000000)

	for i := 0; i < 261; i++ {
		if i < 32 || i > 126 {
			data[504+i] = 1
		} else {
			data[504+i] = 3
		}
	}
	data[897] = 1
	data[764] = 1
	for i := 503; i > 0; i-- {
		data[i] = data[2*i] + data[2*i+1]
	}

	sub1 := func() {
		for i := 504; i < 1008; i++ {
			if data[i] != 0 {
				data[i] = (data[i] >> 1) + 1
			}
		}
		for i := 503; i > 0; i-- {
			data[i] = data[2*i] + data[2*i+1]
		}
	}
	sub2 := func(arg uint32) {
		arg += 504
		for arg > 0 {
			data[arg]++
			arg >>= 1
		}
		if data[1] >= 0x2000 {
			sub1()
		}
	}
	sub3 := func(a uint32) uint32 {
		if a == 0 {
			return 0
		}
		tot := uint32(data[1])
		a16 := a << 16
		d1 := uint32(uint16(a16 / tot))
		d2 := uint32(uint16(((a16 % tot) << 16) / tot))
		j := bitcount
		res := uint32(uint16((uint32(uint16(j)) * d1) >> 16))
		j >>= 16
		return res + uint32(uint16((uint32(uint16(j))*d2)>>16)) + (d1 * j)
	}
	getBits := func(num uint32) (uint32, error) {
		var ret uint32
		for num > 0 {
			num--
			var bit uint32
			bitcount >>= 1
			if bitbuf >= bitcount {
				bit = 1
				bitbuf -= bitcount
			}
			if bitcount == 0 {
				return 0, fmt.Errorf("shrink: arithmetic underflow")
			}
			for bitcount < 0x1000000 {
				bitbuf = (bitbuf << 8) | getChar()
				bitcount <<= 8
			}
			ret = (ret << 1) | bit
		}
		return ret, nil
	}

	winSize := uint32(1) << (10 + uint32(bits))
	winMask := winSize - 1
	window := make([]byte, winSize)
	var pos uint32
	outPos := 0
	putChar := func(b byte) {
		if outPos < origSize {
			out[outPos] = b
			outPos++
		}
		window[pos&winMask] = b
		pos++
	}

	var j uint32
	for outPos < origSize {
		if j <= pos {
			if j < 48 {
				sub2(j + 261)
			}
			i := uint32(4)
			var k uint32
			for i < j+4 {
				i <<= 1
				k++
			}
			if i == j+4 && k < 14 {
				if k < 13 {
					idx := (k << 1) + 394
					sub2(idx)
					sub2(idx + 1)
				}
				idx := (k << 1) + 420
				sub2(idx)
				sub2(idx + 1)
				idx += 28
				sub2(idx)
				sub2(idx + 1)
				idx += 28
				sub2(idx)
				sub2(idx + 1)
				if k < 7 {
					for u := uint32(0); u < 4; u++ {
						sub2((k << 2) + u + 309)
					}
				}
				for u := uint32(0); u < 4; u++ {
					sub2(14*u + k + 337)
				}
			}
			j++
			if j >= 48 {
				if j != 48 {
					j = ((j + 3) << 1) - 4
				} else {
					j = 60
				}
			}
		} else {
			m := uint32(1)
			var i, l uint32
			for m < 504 {
				m <<= 1
				k := sub3(i + uint32(data[m]))
				if k <= bitbuf {
					l = k
					i += uint32(data[m])
					m++
				}
			}

			bitbuf -= l
			bitcount = sub3(uint32(data[m]))
			if bitcount == 0 {
				return nil, fmt.Errorf("shrink: arithmetic range underflow")
			}

			inc := uint16(3 + (data[1] >> 10))
			for idx := m; idx > 0; idx >>= 1 {
				data[idx] += inc
			}
			if data[1] >= 0x2000 {
				sub1()
			}
			for bitcount < 0x1000000 {
				bitbuf = (bitbuf << 8) | getChar()
				bitcount <<= 8
			}

			sym := m - 504
			if sym < 0x100 {
				putChar(byte(sym))
			} else if sym < 261 {
				var cnt uint32
				if sym < 260 {
					k := sym - 256
					gb, err := getBits(k + 2)
					if err != nil {
						return nil, err
					}
					cnt = 2 + gb + shrinkData[k]
				} else {
					var err error
					cnt, err = getBits(16)
					if err != nil {
						return nil, err
					}
				}
				pos2 := pos - 1
				for cnt > 0 && outPos < origSize {
					cnt--
					putChar(window[pos2&winMask])
					pos2++
				}
			} else if sym < 309 {
				dist := sym - 259
				pos2 := pos - dist
				for u := 0; u < 2 && outPos < origSize; u++ {
					putChar(window[pos2&winMask])
					pos2++
				}
			} else {
				var dist, cnt uint32
				if sym < 337 {
					k := sym - 309
					gb, err := getBits(k >> 2)
					if err != nil {
						return nil, err
					}
					dist = ((gb << 2) | (k & 3)) + shrinkData[k>>2] + 3
					cnt = 3
				} else if sym < 393 {
					t := sym - 337
					k := t / 14
					r := t % 14
					gb1, err := getBits(k + 2)
					if err != nil {
						return nil, err
					}
					gb2, err := getBits(r + 2)
					if err != nil {
						return nil, err
					}
					cnt = gb1 + shrinkData[k] + 8
					dist = gb2 + shrinkData[r] + cnt
				} else if sym == 393 {
					var err error
					cnt, err = getBits(16)
					if err != nil {
						return nil, err
					}
					dist, err = getBits(16)
					if err != nil {
						return nil, err
					}
				} else {
					var base uint32
					switch {
					case sym < 420:
						cnt = 4
						base = 394
					case sym < 448:
						cnt = 5
						base = 420
					case sym < 476:
						cnt = 6
						base = 448
					default:
						cnt = 7
						base = 476
					}
					k := sym - base
					gb, err := getBits(1 + (k >> 1))
					if err != nil {
						return nil, err
					}
					dist = ((gb << 1) | (k & 1)) + shrinkData[k>>1] + cnt
				}
				pos2 := pos - dist
				for cnt > 0 && outPos < origSize {
					cnt--
					putChar(window[pos2&winMask])
					pos2++
				}
			}
		}
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "CDAF",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	var out []format.Entry
	for _, m := range members {
		if m.deleted {
			continue
		}
		meth := "Store"
		if m.method > 0 {
			meth = fmt.Sprintf("Shrink-%d", m.method)
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         meth,
			CRC:            uint32(m.crc16),
			HasCRC:         m.crc16 != 0,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.deleted {
			continue
		}
		body, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
		if err != nil {
			return err
		}
		var raw []byte
		meth := "Store"
		if m.method == 0 {
			if int64(len(body)) < m.origSize {
				return fmt.Errorf("shrink: %q truncated stored body", m.name)
			}
			raw = body[:m.origSize]
		} else {
			meth = fmt.Sprintf("Shrink-%d", m.method)
			if m.origSize > 0 {
				if len(body) < 4 {
					return fmt.Errorf("shrink: %q truncated compressed body", m.name)
				}
				raw, err = deShrink(body[4:], m.method, int(m.origSize))
				if err != nil {
					return fmt.Errorf("shrink: %q: %w", m.name, err)
				}
			}
		}
		if m.crc16 != 0 {
			if got := crc16.ChecksumARC(raw); got != m.crc16 {
				return fmt.Errorf("shrink: %q CRC-16 mismatch (got 0x%04x, want 0x%04x)", m.name, got, m.crc16)
			}
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         meth,
			CRC:            uint32(m.crc16),
			HasCRC:         m.crc16 != 0,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}

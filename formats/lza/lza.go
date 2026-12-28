package lza

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/formats/lzz"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	lzaV2HeaderSize = 0x2B
	lzaV2DirOffset  = 0x7E
	lzaV2EntrySize  = 0x29

	lzaV1DataOffset = 0x15
	lzaV1EntrySize  = 0x28

	lzaMethodStore   = 2
	lzaMethodLZSS    = 3
	lzaMethodChiefLZ = 4
)

var (
	lzaV2Magic = [13]byte{0x0C, 0x04, 0x0D, 'C', 'h', 'f', 'L', 'Z', '_', '2', 0x05, 0x06, 0x04}
	lzaV1Magic = [11]byte{0x0A, 0x04, 0x0D, 'C', 'h', 'f', 'L', 'Z', 0x05, 0x06, 0x08}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Dr. Abimbola Olowofoyeku's ChiefLZ
// multi-file archives (.lza, both v2 "ChfLZ_2" with ChiefLZ method-4 adaptive
// Huffman+LZ77 and IEEE CRC-32, and v1 "ChfLZ" with 4 KiB LZSS).
type Format struct{}

func (f *Format) ID() string           { return "lza" }
func (f *Format) Name() string         { return "ChiefLZA Archive (LZA)" }
func (f *Format) Extensions() []string { return []string{"lza"} }
func (f *Format) Headerless() bool     { return false }

type lzaMember struct {
	name     string
	isDir    bool
	compSize uint32
	origSize uint32
	modTime  time.Time
	crc32    uint32
	hasCRC   bool
	method   byte
	isV1     bool
	dataOff  int64
}

type parsedLZA struct {
	variant string
	members []lzaMember
}

func buildV2Path(dir []byte, nameOff []int, nameLen []int, parents []int, idx int) (string, error) {
	var parts []string
	walk := idx
	for depth := 0; depth <= 64; depth++ {
		l := nameLen[walk]
		off := nameOff[walk]
		comp := make([]byte, l)
		for i := 0; i < l; i++ {
			c := dir[off+i] - byte(i+4)
			if c < 0x20 || c == '/' || c == '\\' || c == ':' {
				return "", fmt.Errorf("lza: invalid filename byte 0x%02X", c)
			}
			comp[i] = c
		}
		parts = append(parts, string(comp))
		p := parents[walk]
		if p < 0 || p >= len(parents) || p == idx {
			break
		}
		walk = p
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/"), nil
}

func parseV2(r io.ReaderAt, size int64) (*parsedLZA, error) {
	if size < lzaV2DirOffset {
		return nil, errors.New("lza: archive too small for v2")
	}
	var hdr [lzaV2HeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:13], lzaV2Magic[:]) {
		return nil, errors.New("lza: invalid v2 magic")
	}
	count := int64(binary.LittleEndian.Uint32(hdr[0x17:0x1B]))
	nameBytes := int64(binary.LittleEndian.Uint32(hdr[0x23:0x27]))
	if count <= 0 || count >= 0x100000 || nameBytes <= 0 || nameBytes >= 0x1000000 {
		return nil, errors.New("lza: invalid v2 directory counts")
	}
	entriesSize := count * lzaV2EntrySize
	dirSize := entriesSize + nameBytes
	if lzaV2DirOffset+dirSize > size {
		return nil, errors.New("lza: v2 directory exceeds archive bounds")
	}
	dir := make([]byte, dirSize)
	if _, err := r.ReadAt(dir, lzaV2DirOffset); err != nil {
		return nil, err
	}

	n := int(count)
	nameOff := make([]int, n)
	nameLen := make([]int, n)
	parents := make([]int, n)

	namePos := int(entriesSize)
	nameRem := int(nameBytes)
	dataOff := int64(lzaV2DirOffset) + dirSize

	for i := 0; i < n; i++ {
		e := dir[i*lzaV2EntrySize : (i+1)*lzaV2EntrySize]
		nl := int(e[0x23])
		if nl == 0 || nl > nameRem {
			return nil, errors.New("lza: invalid v2 name table")
		}
		nameOff[i] = namePos
		nameLen[i] = nl
		namePos += nl
		nameRem -= nl

		packed := binary.LittleEndian.Uint32(e[0x0F:0x13])
		unpacked := binary.LittleEndian.Uint32(e[0x13:0x17])
		if packed > 0x7FFFFFFF || unpacked > 0x7FFFFFFF || dataOff+int64(packed) > size {
			return nil, errors.New("lza: v2 member exceeds archive bounds")
		}
		var pf uint16
		if e[0] == 0 {
			pf = binary.LittleEndian.Uint16(e[0x01:0x03])
		} else {
			pf = binary.LittleEndian.Uint16(e[0x03:0x05])
		}
		if pf == 0 {
			parents[i] = -1
		} else {
			parents[i] = int(pf) - 1
		}
		dataOff += int64(packed)
	}
	if nameRem != 0 {
		return nil, errors.New("lza: v2 name table length mismatch")
	}

	members := make([]lzaMember, 0, n)
	dataOff = int64(lzaV2DirOffset) + dirSize
	for i := 0; i < n; i++ {
		e := dir[i*lzaV2EntrySize : (i+1)*lzaV2EntrySize]
		packed := binary.LittleEndian.Uint32(e[0x0F:0x13])
		unpacked := binary.LittleEndian.Uint32(e[0x13:0x17])
		dosTime := binary.LittleEndian.Uint16(e[0x17:0x19])
		dosDate := binary.LittleEndian.Uint16(e[0x19:0x1B])
		wantCRC := binary.LittleEndian.Uint32(e[0x1F:0x23])
		meth := e[0x28]

		fullName, err := buildV2Path(dir, nameOff, nameLen, parents, i)
		if err != nil {
			return nil, err
		}
		members = append(members, lzaMember{
			name:     fullName,
			isDir:    e[0] != 0,
			compSize: packed,
			origSize: unpacked,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			crc32:    wantCRC,
			hasCRC:   e[0] == 0,
			method:   meth,
			dataOff:  dataOff,
		})
		dataOff += int64(packed)
	}

	return &parsedLZA{variant: "ChiefLZA v2", members: members}, nil
}

func parseV1(r io.ReaderAt, size int64) (*parsedLZA, error) {
	if size < lzaV1DataOffset+lzaV1EntrySize {
		return nil, errors.New("lza: archive too small for v1")
	}
	var hdr [lzaV1DataOffset]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:11], lzaV1Magic[:]) {
		return nil, errors.New("lza: invalid v1 magic")
	}
	count := int(binary.LittleEndian.Uint16(hdr[0x13:0x15]))
	if count == 0 || int64(lzaV1DataOffset)+int64(count)*lzaV1EntrySize > size {
		return nil, errors.New("lza: invalid v1 entry count")
	}
	dirSize := count * lzaV1EntrySize
	dir := make([]byte, dirSize)
	if _, err := r.ReadAt(dir, lzaV1DataOffset); err != nil {
		return nil, err
	}

	dataOff := int64(lzaV1DataOffset + dirSize)
	members := make([]lzaMember, 0, count)
	for i := 0; i < count; i++ {
		e := dir[i*lzaV1EntrySize : (i+1)*lzaV1EntrySize]
		packed := binary.LittleEndian.Uint32(e[0x0F:0x13])
		unpacked := binary.LittleEndian.Uint32(e[0x13:0x17])
		dosTime := binary.LittleEndian.Uint16(e[0x17:0x19])
		dosDate := binary.LittleEndian.Uint16(e[0x19:0x1B])
		nl := int(e[0x1B])
		if nl == 0 || nl > 12 || packed > 0x7FFFFFFF || unpacked > 0x7FFFFFFF || dataOff+int64(packed) > size {
			return nil, errors.New("lza: malformed v1 directory entry")
		}
		nameBytes := e[0x1C : 0x1C+nl]
		for _, c := range nameBytes {
			if c < 0x20 || c == '/' || c == '\\' || c == ':' {
				return nil, errors.New("lza: invalid v1 filename character")
			}
		}
		meth := byte(lzaMethodStore)
		if e[0x0E] != 0 {
			meth = lzaMethodLZSS
		}
		members = append(members, lzaMember{
			name:     string(nameBytes),
			compSize: packed,
			origSize: unpacked,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			method:   meth,
			isV1:     true,
			dataOff:  dataOff,
		})
		dataOff += int64(packed)
	}
	return &parsedLZA{variant: "ChiefLZA v1", members: members}, nil
}

func parseLZA(r io.ReaderAt, size int64) (*parsedLZA, error) {
	if arc, err := parseV2(r, size); err == nil {
		return arc, nil
	}
	return parseV1(r, size)
}

func decodeV1LZSS(in []byte, origSize int) ([]byte, error) {
	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, err
	}
	var ring [4096]byte
	i, at, r := 0, 0, 0
	var flags uint32
	for i < len(in) {
		flags >>= 1
		if (flags & 0x100) == 0 {
			flags = uint32(in[i]) | 0xFF00
			i++
			if i >= len(in) {
				break
			}
		}
		if (flags & 1) != 0 {
			if at >= origSize {
				return nil, errors.New("lza: v1 LZSS output overflow")
			}
			b := in[i]
			i++
			out[at] = b
			at++
			ring[r] = b
			r = (r + 1) & 0xFFF
		} else {
			if len(in)-i < 2 {
				return nil, io.ErrUnexpectedEOF
			}
			b0, b1 := in[i], in[i+1]
			i += 2
			pos := (int(b1>>4)<<8 | int(b0)) + 0x12
			length := int(b1&0x0F) + 3
			if length > origSize-at {
				return nil, errors.New("lza: v1 LZSS match overflow")
			}
			for length > 0 {
				c := ring[pos&0xFFF]
				pos++
				out[at] = c
				at++
				ring[r] = c
				r = (r + 1) & 0xFFF
				length--
			}
		}
	}
	if at != origSize {
		return nil, fmt.Errorf("lza: v1 LZSS decoded %d != expected %d", at, origSize)
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseLZA(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    arc.variant,
	}
}

func methodLabel(m lzaMember) string {
	switch m.method {
	case lzaMethodStore:
		return "Store"
	case lzaMethodLZSS:
		return "LZSS"
	case lzaMethodChiefLZ:
		return "ChiefLZ"
	default:
		return fmt.Sprintf("ChiefLZ-M%d", m.method)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseLZA(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(arc.members))
	for _, m := range arc.members {
		if m.isDir {
			out = append(out, format.Entry{
				Name:    m.name,
				IsDir:   true,
				ModTime: m.modTime,
			})
			continue
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         methodLabel(m),
			CRC:            m.crc32,
			HasCRC:         m.hasCRC,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseLZA(r, size)
	if err != nil {
		return err
	}
	for _, m := range arc.members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				IsDir:   true,
				ModTime: m.modTime,
			}, nil); err != nil {
				return err
			}
			continue
		}
		payload := make([]byte, m.compSize)
		if m.compSize > 0 {
			if _, err := r.ReadAt(payload, m.dataOff); err != nil {
				return fmt.Errorf("lza: read %s: %w", m.name, err)
			}
		}

		var data []byte
		if m.origSize == 0 && m.compSize == 0 {
			data = nil
		} else if m.method == lzaMethodStore {
			if m.compSize != m.origSize {
				return fmt.Errorf("lza: stored %s size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			data = payload
		} else if m.method == lzaMethodLZSS {
			data, err = decodeV1LZSS(payload, int(m.origSize))
			if err != nil {
				return fmt.Errorf("lza: decode %s: %w", m.name, err)
			}
		} else if m.method == lzaMethodChiefLZ {
			data, err = lzz.Decompress(payload, int(m.origSize))
			if err != nil {
				return fmt.Errorf("lza: decode %s: %w", m.name, err)
			}
		} else {
			return fmt.Errorf("lza: unsupported compression method %d for %q", m.method, m.name)
		}

		if m.hasCRC {
			if gotCRC := crc32.ChecksumIEEE(data); gotCRC != m.crc32 {
				return fmt.Errorf("lza: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
			}
		}

		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         methodLabel(m),
			CRC:            m.crc32,
			HasCRC:         m.hasCRC,
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

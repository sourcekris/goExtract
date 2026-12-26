package paq

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	paqArchiveHeaderSize = 24
	paqMemberHeaderSize  = 32

	paqTagStored = 0x00
	paqTagDir    = 0x55
	paqTagLZW    = 0xAA

	paqStoreChunkSize = 0xFF00
	paqEOFCode        = 0x0FFF
	paqMaxNodes       = 4096
)

var paqMagic = [8]byte{0xA0, 0x38, 0x2D, 0x27, 0x26, 0x8C, 0xB7, 0xBE}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Dmitry Dvoinikov's oPAQue v1.0
// (formerly PAK, .paq) archives, supporting 12-bit leaf-pruning LZW (0xAA),
// XOR-obfuscated stored members (0x00), nested directory records (0x55), and
// oPAQue's dual-16-bit word checksum verification.
type Format struct{}

func (f *Format) ID() string           { return "paq" }
func (f *Format) Name() string         { return "oPAQue Archive (PAQ)" }
func (f *Format) Extensions() []string { return []string{"paq"} }
func (f *Format) Headerless() bool     { return false }

type paqMember struct {
	name     string
	tag      byte
	origSize uint32
	compSize uint32
	checksum uint32
	attr     byte
	dataOff  int64
	isDir    bool
}

func (m paqMember) methodName() string {
	switch m.tag {
	case paqTagLZW:
		return "LZW-12P"
	case paqTagStored:
		return "Store"
	default:
		return fmt.Sprintf("PAQ-0x%02X", m.tag)
	}
}

func parsePAQ(r io.ReaderAt, size int64) (uint16, []paqMember, error) {
	if size < paqArchiveHeaderSize {
		return 0, nil, fmt.Errorf("paq: archive too small (%d bytes)", size)
	}
	var hdr [paqArchiveHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, nil, err
	}
	if !bytes.Equal(hdr[:8], paqMagic[:]) {
		return 0, nil, fmt.Errorf("paq: invalid magic")
	}
	wantSize := int64(binary.LittleEndian.Uint32(hdr[16:20]))
	if wantSize != size {
		return 0, nil, fmt.Errorf("paq: archive size mismatch (header %d != actual %d)", wantSize, size)
	}
	numEntries := binary.LittleEndian.Uint32(hdr[20:24])
	if numEntries > uint32((size-paqArchiveHeaderSize)/paqMemberHeaderSize) {
		return 0, nil, fmt.Errorf("paq: implausible entry count %d", numEntries)
	}

	xorKey := binary.LittleEndian.Uint16(hdr[0:2])
	members := make([]paqMember, 0, numEntries)
	var dirStack []string
	off := int64(paqArchiveHeaderSize)

	for i := uint32(0); i < numEntries; i++ {
		if off+paqMemberHeaderSize > size {
			return 0, nil, fmt.Errorf("paq: truncated member %d header at offset %d", i, off)
		}
		var mh [paqMemberHeaderSize]byte
		if _, err := r.ReadAt(mh[:], off); err != nil {
			return 0, nil, err
		}
		off += paqMemberHeaderSize

		tag := mh[0]
		nameLen := int(mh[1])
		if nameLen == 0 || nameLen > 12 {
			return 0, nil, fmt.Errorf("paq: member %d invalid Pascal filename length %d", i, nameLen)
		}
		rawName := strings.TrimSpace(string(mh[2 : 2+nameLen]))
		origSize := binary.LittleEndian.Uint32(mh[14:18])
		compSize := binary.LittleEndian.Uint32(mh[18:22])
		checksum := binary.LittleEndian.Uint32(mh[22:26])
		attr := mh[26]

		switch tag {
		case paqTagDir:
			if rawName == ".." {
				if len(dirStack) > 0 {
					dirStack = dirStack[:len(dirStack)-1]
				}
			} else {
				dirStack = append(dirStack, rawName)
				members = append(members, paqMember{
					name:  path.Join(dirStack...),
					tag:   tag,
					attr:  attr,
					isDir: true,
				})
			}
		case paqTagStored, paqTagLZW:
			dataLen := int64(compSize)
			if tag == paqTagStored {
				// Stored data is always padded to an even byte boundary on disk.
				paddedOrig := (int64(origSize) + 1) &^ 1
				if dataLen == 0 && paddedOrig > 0 {
					dataLen = paddedOrig
				}
				if dataLen < paddedOrig {
					return 0, nil, fmt.Errorf("paq: stored member %q size %d < padded original %d", rawName, dataLen, paddedOrig)
				}
			}
			dataOff := off
			nextOff := dataOff + dataLen
			if nextOff > size {
				return 0, nil, fmt.Errorf("paq: member %q data exceeds archive bounds (%d > %d)", rawName, nextOff, size)
			}
			fullName := rawName
			if len(dirStack) > 0 {
				fullName = path.Join(append(append([]string{}, dirStack...), rawName)...)
			}
			members = append(members, paqMember{
				name:     fullName,
				tag:      tag,
				origSize: origSize,
				compSize: uint32(dataLen),
				checksum: checksum,
				attr:     attr,
				dataOff:  dataOff,
			})
			off = nextOff
		default:
			return 0, nil, fmt.Errorf("paq: unsupported member tag 0x%02X for %q", tag, rawName)
		}
	}

	if off != size {
		return 0, nil, fmt.Errorf("paq: unexpected trailing data (%d bytes)", size-off)
	}
	return xorKey, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < paqArchiveHeaderSize {
		return format.ProbeResult{}
	}
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:], paqMagic[:]) {
		return format.ProbeResult{}
	}
	if _, _, err := parsePAQ(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "oPAQue v1.0",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parsePAQ(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		if m.isDir {
			out = append(out, format.Entry{
				Name:  m.name,
				IsDir: true,
			})
			continue
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			Method:         m.methodName(),
			CRC:            m.checksum,
			HasCRC:         true,
		})
	}
	return out, nil
}

// paqWordChecksum computes oPAQue's dual-16-bit word sum (PAQ.EXE @ 0x144E).
func paqWordChecksum(data []byte) uint32 {
	var bx, dx uint16
	for i := 0; i+1 < len(data); i += 2 {
		w := binary.LittleEndian.Uint16(data[i : i+2])
		sum := uint32(bx) + uint32(w)
		bx = uint16(sum)
		dx = uint16(uint32(dx) + uint32(bx) + (sum >> 16))
	}
	return uint32(bx) | (uint32(dx) << 16)
}

// decodeStored reverses oPAQue's word-XOR obfuscation and computes its checksum
// in 0xFF00-byte chunks (PAQ.EXE @ 0x28CE..0x29B4, 0x14BE).
func decodeStored(raw []byte, origSize uint32, xorKey uint16) ([]byte, uint32, error) {
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, 0, err
	}
	out := make([]byte, 0, initCap)
	var bx, dx uint16
	rem := int(origSize)
	pos := 0
	for rem > 0 {
		chunk := rem
		if chunk > paqStoreChunkSize {
			chunk = paqStoreChunkSize
		}
		readLen := (chunk + 1) &^ 1
		if pos+readLen > len(raw) {
			return nil, 0, io.ErrUnexpectedEOF
		}
		ax := xorKey
		buf := make([]byte, readLen)
		copy(buf, raw[pos:pos+readLen])
		pos += readLen

		for i := 0; i+1 < readLen; i += 2 {
			w := binary.LittleEndian.Uint16(buf[i:i+2]) ^ ax
			binary.LittleEndian.PutUint16(buf[i:i+2], w)
			carry := ax & 1
			ax = (ax >> 1) | (carry << 15)
			if carry != 0 {
				ax = (ax >> 8) | (ax << 8)
			}
			sum := uint32(bx) + uint32(w)
			bx = uint16(sum)
			dx = uint16(uint32(dx) + uint32(bx) + (sum >> 16))
		}
		out = append(out, buf[:chunk]...)
		rem -= chunk
	}
	return out, uint32(bx) | (uint32(dx) << 16), nil
}

type paqLZWNode struct {
	active     bool
	ch         byte
	parent     uint16
	childCount uint16
	leafPrev   uint16 // 0 means none (valid leaves are always >= 256)
	leafNext   uint16
}

// decodePAQLZW implements oPAQue's 12-bit leaf-pruning LZW decoder
// (PAQ.EXE @ 0x3017..0x33DC).
func decodePAQLZW(src []byte, origSize uint32) ([]byte, error) {
	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	var nodes [paqMaxNodes]paqLZWNode
	for i := 0; i < 256; i++ {
		nodes[i].active = true
		nodes[i].ch = byte(i)
	}
	nextFree := uint16(256)
	count := uint16(256)
	leafHead := uint16(0)

	// 12-bit LSB-first packed code reader (2 codes per 3 bytes).
	pos := 0
	odd := false
	readCode := func() (uint16, error) {
		if !odd {
			if pos+1 >= len(src) {
				return 0, io.ErrUnexpectedEOF
			}
			c := uint16(src[pos]) | (uint16(src[pos+1]&0x0F) << 8)
			pos++
			odd = true
			return c, nil
		}
		if pos+1 >= len(src) {
			return 0, io.ErrUnexpectedEOF
		}
		c := (uint16(src[pos]) >> 4) | (uint16(src[pos+1]) << 4)
		pos += 2
		odd = false
		return c, nil
	}

	out := make([]byte, 0, initCap)
	stack := make([]byte, 0, paqMaxNodes)

	emitString := func(code uint16) (byte, error) {
		if code < 256 {
			out = append(out, byte(code))
			return byte(code), nil
		}
		stack = stack[:0]
		cur := code
		for cur >= 256 {
			if !nodes[cur].active || len(stack) >= paqMaxNodes {
				return 0, fmt.Errorf("paq: corrupt LZW dictionary chain at code %d", code)
			}
			stack = append(stack, nodes[cur].ch)
			cur = nodes[cur].parent
		}
		first := byte(cur)
		out = append(out, first)
		for i := len(stack) - 1; i >= 0; i-- {
			out = append(out, stack[i])
		}
		return first, nil
	}

	firstCode, err := readCode()
	if err != nil {
		return nil, err
	}
	if firstCode == paqEOFCode {
		return out, nil
	}
	if !nodes[firstCode].active {
		return nil, fmt.Errorf("paq: invalid initial LZW code %d", firstCode)
	}
	if _, err := emitString(firstCode); err != nil {
		return nil, err
	}
	prev := firstCode

	for {
		code, err := readCode()
		if err != nil {
			return nil, err
		}
		if code == paqEOFCode {
			break
		}

		var firstChar byte
		if nodes[code].active {
			firstChar, err = emitString(code)
			if err != nil {
				return nil, err
			}
		} else if code == nextFree {
			firstChar, err = emitString(prev)
			if err != nil {
				return nil, err
			}
			out = append(out, firstChar)
		} else {
			return nil, fmt.Errorf("paq: invalid LZW code %d (nextFree=%d)", code, nextFree)
		}

		if uint32(len(out)) > origSize {
			return nil, fmt.Errorf("paq: LZW output exceeded expected size %d", origSize)
		}

		if count == paqEOFCode {
			// Prune all leaf nodes currently on the leaf list (PAQ.EXE @ 0x31B6).
			// Note: no new dictionary entry is inserted on a prune step.
			cur := leafHead
			leafHead = 0
			for cur != 0 {
				next := nodes[cur].leafNext
				p := nodes[cur].parent
				if p >= 256 {
					nodes[p].childCount--
					if nodes[p].childCount == 0 {
						nodes[p].leafPrev = 0
						nodes[p].leafNext = leafHead
						if leafHead != 0 {
							nodes[leafHead].leafPrev = p
						}
						leafHead = p
					}
				}
				nodes[cur].active = false
				count--
				cur = next
			}
			// Scan forward from 256 for the first free slot (PAQ.EXE @ 0x323A -> 0x31A2).
			slot := uint16(256)
			for nodes[slot].active {
				slot = (slot + 1) & 0x0FFF
			}
			nextFree = slot
		} else {
			// Insert new entry (prev, firstChar) at nextFree (PAQ.EXE @ 0x3100).
			count++
			if prev >= 256 {
				nodes[prev].childCount++
				if nodes[prev].childCount == 1 {
					// Unlink prev from the doubly-linked leaf list.
					lp := nodes[prev].leafPrev
					ln := nodes[prev].leafNext
					if lp != 0 {
						nodes[lp].leafNext = ln
					} else {
						leafHead = ln
					}
					if ln != 0 {
						nodes[ln].leafPrev = lp
					}
				}
			}
			slot := nextFree
			nodes[slot] = paqLZWNode{
				active:     true,
				ch:         firstChar,
				parent:     prev,
				childCount: 0,
				leafPrev:   0,
				leafNext:   leafHead,
			}
			if leafHead != 0 {
				nodes[leafHead].leafPrev = slot
			}
			leafHead = slot

			// Advance nextFree to next inactive slot (wrapping 12-bit index).
			slot = (slot + 1) & 0x0FFF
			for nodes[slot].active {
				slot = (slot + 1) & 0x0FFF
			}
			nextFree = slot
		}

		prev = code
	}

	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	xorKey, members, err := parsePAQ(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{Name: m.name, IsDir: true}, nil); err != nil {
				return err
			}
			continue
		}

		if _, err := archiveutil.CheckOutputSize(int64(m.origSize), 0); err != nil {
			return fmt.Errorf("paq: %s: %w", m.name, err)
		}
		raw, err := archiveutil.ReadSlice(r, size, m.dataOff, int64(m.compSize))
		if err != nil {
			return fmt.Errorf("paq: read %s: %w", m.name, err)
		}

		var data []byte
		var gotSum uint32
		switch m.tag {
		case paqTagStored:
			data, gotSum, err = decodeStored(raw, m.origSize, xorKey)
			if err != nil {
				return fmt.Errorf("paq: decode %s: %w", m.name, err)
			}
		case paqTagLZW:
			gotSum = paqWordChecksum(raw)
			if gotSum != m.checksum {
				return fmt.Errorf("paq: %s checksum mismatch: got 0x%08X, want 0x%08X", m.name, gotSum, m.checksum)
			}
			data, err = decodePAQLZW(raw, m.origSize)
			if err != nil {
				return fmt.Errorf("paq: decode %s: %w", m.name, err)
			}
		default:
			return fmt.Errorf("paq: unsupported tag 0x%02X for %s", m.tag, m.name)
		}

		if gotSum != m.checksum {
			return fmt.Errorf("paq: %s checksum mismatch: got 0x%08X, want 0x%08X", m.name, gotSum, m.checksum)
		}
		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("paq: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			Method:         m.methodName(),
			CRC:            m.checksum,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

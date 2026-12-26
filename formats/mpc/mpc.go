package mpc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	mpcMemberHeaderFixed = 26
	mpcTrailerSize       = 4

	mpcMethodStore = 0
	mpcMethodLZW   = 1

	// MPC v3.00 initializes IEEE CRC-32 to 0xACB300FF (PDC.EXE @ 0x20F1)
	// and bitwise-inverts the final value (so empty files have CRC 0x534CFF00).
	mpcCRCSeed uint32 = 0xACB300FF

	mpcMaxCode = 8191 // 13-bit max code (0x1FFF)
)

var (
	mpcMagic   = [4]byte{'M', 'P', '3', 0x1A}
	mpcTrailer = [4]byte{0x1B, 0x02, 0x02, 0x1A}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Marco Czudej's Power Compressor III
// (MPC v3.00 / PDC, .mp3) archives, supporting Method 0 (Store) and Method 1
// (9..13-bit LSB-first leaf-pruning LZW with ESC 256 control codes) plus
// MPC's seeded IEEE CRC-32 verification.
type Format struct{}

func (f *Format) ID() string           { return "mpc" }
func (f *Format) Name() string         { return "Marco Czudej's Power Compressor III (MPC)" }
func (f *Format) Extensions() []string { return []string{"mp3", "mpc"} }
func (f *Format) Headerless() bool     { return false }

type mpcMember struct {
	flags    uint16
	method   uint16
	modTime  time.Time
	crc32    uint32
	compSize uint32
	origSize uint32
	name     string
	dataOff  int64
}

func (m mpcMember) methodName() string {
	switch m.method {
	case mpcMethodStore:
		return "Store"
	case mpcMethodLZW:
		return "MPC-LZW13"
	default:
		return fmt.Sprintf("MPC-M%d", m.method)
	}
}

func mpcCRC32(data []byte) uint32 {
	crc := mpcCRCSeed
	tab := crc32.IEEETable
	for _, b := range data {
		crc = (crc >> 8) ^ tab[byte(crc)^b]
	}
	return ^crc
}

func parseMPC(r io.ReaderAt, size int64) ([]mpcMember, error) {
	if size < mpcMemberHeaderFixed+mpcTrailerSize {
		return nil, fmt.Errorf("mpc: archive too small (%d bytes)", size)
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(head[:], mpcMagic[:]) {
		return nil, fmt.Errorf("mpc: invalid magic")
	}

	var members []mpcMember
	off := int64(0)
	sawTrailer := false

	for off < size {
		if off+mpcTrailerSize <= size {
			var tag [4]byte
			if _, err := r.ReadAt(tag[:], off); err != nil {
				return nil, err
			}
			if bytes.Equal(tag[:], mpcTrailer[:]) {
				off += mpcTrailerSize
				sawTrailer = true
				break
			}
		}

		if off+mpcMemberHeaderFixed > size {
			return nil, fmt.Errorf("mpc: truncated member header at offset %d", off)
		}
		var mh [mpcMemberHeaderFixed]byte
		if _, err := r.ReadAt(mh[:], off); err != nil {
			return nil, err
		}
		if !bytes.Equal(mh[:4], mpcMagic[:]) {
			return nil, fmt.Errorf("mpc: invalid member magic at offset %d", off)
		}

		flags := binary.LittleEndian.Uint16(mh[4:6])
		method := binary.LittleEndian.Uint16(mh[6:8])
		dosTime := binary.LittleEndian.Uint16(mh[8:10])
		dosDate := binary.LittleEndian.Uint16(mh[10:12])
		wantCRC := binary.LittleEndian.Uint32(mh[12:16])
		compSize := binary.LittleEndian.Uint32(mh[16:20])
		origSize := binary.LittleEndian.Uint32(mh[20:24])
		nameLen := int(binary.LittleEndian.Uint16(mh[24:26]))
		if nameLen == 0 || nameLen > 255 || off+mpcMemberHeaderFixed+int64(nameLen) > size {
			return nil, fmt.Errorf("mpc: invalid filename length %d at offset %d", nameLen, off)
		}
		nameBuf := make([]byte, nameLen)
		if _, err := r.ReadAt(nameBuf, off+mpcMemberHeaderFixed); err != nil {
			return nil, err
		}
		name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(nameBuf)), "\\", "/"), "/")
		if name == "" {
			return nil, fmt.Errorf("mpc: empty member filename at offset %d", off)
		}

		dataOff := off + mpcMemberHeaderFixed + int64(nameLen)
		nextOff := dataOff + int64(compSize)
		if nextOff > size {
			return nil, fmt.Errorf("mpc: member %q data exceeds archive bounds (%d > %d)", name, nextOff, size)
		}

		members = append(members, mpcMember{
			flags:    flags,
			method:   method,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			crc32:    wantCRC,
			compSize: compSize,
			origSize: origSize,
			name:     name,
			dataOff:  dataOff,
		})
		off = nextOff
	}

	if !sawTrailer || len(members) == 0 {
		return nil, fmt.Errorf("mpc: missing archive trailer or empty archive")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < mpcMemberHeaderFixed+mpcTrailerSize {
		return format.ProbeResult{}
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(head[:], mpcMagic[:]) {
		return format.ProbeResult{}
	}
	if _, err := parseMPC(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "MPC v3.00",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseMPC(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         m.methodName(),
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return out, nil
}

type mpcNode struct {
	parent     int16 // -1 = unused / root
	ch         byte
	childCount uint16
}

// decodeMPCLZW implements MPC v3.00 Method 1 (9..13-bit LSB-first LZW with
// ESC 256 sub-codes: 1 = increment bit width, 2 = prune all leaves into the
// ascending free stack, matching PDC.EXE @ 0x0E16..0x1347).
func decodeMPCLZW(src []byte, origSize uint32) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}

	var nodes [mpcMaxCode + 1]mpcNode
	for i := range nodes {
		nodes[i].parent = -1
	}
	for i := 0; i < 256; i++ {
		nodes[i].ch = byte(i)
	}

	var freeStack [mpcMaxCode - 257 + 1]uint16
	for i := 257; i <= mpcMaxCode; i++ {
		freeStack[i-257] = uint16(i)
	}
	nextFree := 257

	var leafList [mpcMaxCode - 257 + 1]uint16
	pruneLeaves := func() {
		leafCount := 0
		for i := 257; i <= mpcMaxCode; i++ {
			if nodes[i].childCount == 0 {
				leafList[leafCount] = uint16(i)
				leafCount++
			}
		}
		nextFree = mpcMaxCode + 1
		for leafCount > 0 {
			leafCount--
			idx := leafList[leafCount]
			p := nodes[idx].parent
			if p != -1 {
				nodes[p].childCount--
			}
			nodes[idx] = mpcNode{parent: -1}
			nextFree--
			freeStack[nextFree-257] = idx
		}
	}

	addNode := func(parent int, ch byte) {
		if nextFree > mpcMaxCode {
			return
		}
		slot := freeStack[nextFree-257]
		nextFree++
		nodes[slot] = mpcNode{parent: int16(parent), ch: ch, childCount: 0}
		nodes[parent].childCount++
	}

	br := bitreader.NewLSB(bytes.NewReader(src))
	bits := 9

	initCap, err := archiveutil.CheckOutputSize(int64(origSize), 0)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, initCap)
	stack := make([]byte, 0, mpcMaxCode+1)

	firstRaw, err := br.ReadBits(bits)
	if err != nil {
		return nil, err
	}
	if firstRaw > 255 {
		return nil, fmt.Errorf("mpc: invalid initial LZW code %d", firstRaw)
	}
	oldCode := int(firstRaw)
	firstChar := byte(oldCode)
	out = append(out, firstChar)

	for uint32(len(out)) < origSize {
		raw, err := br.ReadBits(bits)
		if err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, err
		}
		code := int(raw)
		if code == 256 {
			sub, err := br.ReadBits(bits)
			if err != nil {
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					break
				}
				return nil, err
			}
			switch sub {
			case 1:
				if bits >= 13 {
					return nil, fmt.Errorf("mpc: bit width overflow")
				}
				bits++
			case 2:
				pruneLeaves()
			case 0:
				return out, nil
			default:
				return nil, fmt.Errorf("mpc: unknown LZW control code %d", sub)
			}
			continue
		}

		if code > mpcMaxCode {
			return nil, fmt.Errorf("mpc: LZW code %d out of range", code)
		}

		inCode := code
		stack = stack[:0]
		if code >= 257 && nodes[code].parent == -1 {
			// KwKwK special case.
			stack = append(stack, firstChar)
			code = oldCode
		}
		for code >= 257 {
			if nodes[code].parent == -1 || len(stack) > mpcMaxCode {
				return nil, fmt.Errorf("mpc: corrupt LZW chain at code %d", inCode)
			}
			stack = append(stack, nodes[code].ch)
			code = int(nodes[code].parent)
		}
		firstChar = byte(code)
		out = append(out, firstChar)
		for i := len(stack) - 1; i >= 0; i-- {
			out = append(out, stack[i])
		}
		if uint32(len(out)) > origSize {
			return nil, fmt.Errorf("mpc: LZW output exceeded expected size %d", origSize)
		}

		addNode(oldCode, firstChar)
		oldCode = inCode
	}

	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseMPC(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		raw := make([]byte, m.compSize)
		if m.compSize > 0 {
			if _, err := r.ReadAt(raw, m.dataOff); err != nil {
				return fmt.Errorf("mpc: read %s: %w", m.name, err)
			}
		}

		var data []byte
		switch m.method {
		case mpcMethodStore:
			if m.compSize != m.origSize {
				return fmt.Errorf("mpc: stored member %q size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			data = raw
		case mpcMethodLZW:
			data, err = decodeMPCLZW(raw, m.origSize)
			if err != nil {
				return fmt.Errorf("mpc: decode %s: %w", m.name, err)
			}
		default:
			return fmt.Errorf("mpc: unsupported compression method %d for %q", m.method, m.name)
		}

		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("mpc: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}
		if gotCRC := mpcCRC32(data); gotCRC != m.crc32 {
			return fmt.Errorf("mpc: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         m.methodName(),
			CRC:            m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

package sqz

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
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/ringbuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sqzArchiveHeaderSize = 8
	sqzMinMemberHdrSize  = 19 // 18 fixed bytes + at least 1 filename byte

	sqzFlagEncrypted = 0x08

	sqzMethodStore = 0
	sqzMethodM4    = 4
)

var sqzMagic = [5]byte{'H', 'L', 'S', 'Q', 'Z'}

// Static match-length and match-distance tables from SQZSFXJR.EXE DGROUP
// (0x0164, 0x01A2, 0x01C2, 0x0202).
var (
	sqzLenBase = [31]uint16{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28,
		32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
	}
	sqzLenExt = [31]uint8{
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 0,
	}
	sqzDistBase = [31]uint16{
		0, 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129,
		193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
	}
	sqzDistExt = [31]uint8{
		0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6,
		6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
	}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Jonas I. Hammarberg's Squeeze It
// (SQZ v1.08.4, .sqz) archives, supporting Method 0 (Store) and Method 4
// (default 32 KiB modified Okumura AR002 LZSS + canonical Huffman) with
// IEEE CRC-32 verification and directory/sub-block skipping.
type Format struct{}

func (f *Format) ID() string           { return "sqz" }
func (f *Format) Name() string         { return "Squeeze It Archive (SQZ)" }
func (f *Format) Extensions() []string { return []string{"sqz"} }
func (f *Format) Headerless() bool     { return false }

type sqzHeader struct {
	version byte
	osType  byte
	flags   byte
}

func (h sqzHeader) isEncrypted() bool { return (h.flags & sqzFlagEncrypted) != 0 }

type sqzMember struct {
	name     string
	method   byte
	compSize uint32
	origSize uint32
	modTime  time.Time
	attr     byte
	crc32    uint32
	dataOff  int64
}

func methodName(m byte) string {
	if m == sqzMethodStore {
		return "Store"
	}
	return fmt.Sprintf("SQZ-M%d", m)
}

func parseSQZ(r io.ReaderAt, size int64) (sqzHeader, []sqzMember, error) {
	var h sqzHeader
	if size < sqzArchiveHeaderSize+1 {
		return h, nil, fmt.Errorf("sqz: archive too small (%d bytes)", size)
	}
	var hdr [sqzArchiveHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return h, nil, err
	}
	if !bytes.Equal(hdr[:5], sqzMagic[:]) {
		return h, nil, fmt.Errorf("sqz: invalid magic")
	}
	if hdr[5] < '1' || hdr[5] > '9' {
		return h, nil, fmt.Errorf("sqz: invalid version byte 0x%02X", hdr[5])
	}
	h.version = hdr[5]
	h.osType = hdr[6]
	h.flags = hdr[7]

	var members []sqzMember
	off := int64(sqzArchiveHeaderSize)
	for off < size {
		var tag [1]byte
		if _, err := r.ReadAt(tag[:], off); err != nil {
			return h, nil, err
		}
		off++
		hdrSize := int(tag[0])
		if hdrSize == 0 {
			break
		}
		if hdrSize <= 18 {
			// Sub-block (comment, security envelope, directory record, etc.):
			// uint16 LE byte count followed by payload.
			if off+2 > size {
				return h, nil, fmt.Errorf("sqz: truncated sub-block length at offset %d", off)
			}
			var sbLen [2]byte
			if _, err := r.ReadAt(sbLen[:], off); err != nil {
				return h, nil, err
			}
			off += 2 + int64(binary.LittleEndian.Uint16(sbLen[:]))
			if off > size {
				return h, nil, fmt.Errorf("sqz: truncated sub-block body")
			}
			continue
		}

		// File member header: 1-byte checksum + hdrSize bytes.
		if off+1+int64(hdrSize) > size {
			return h, nil, fmt.Errorf("sqz: truncated member header at offset %d", off)
		}
		buf := make([]byte, 1+hdrSize)
		if _, err := r.ReadAt(buf, off); err != nil {
			return h, nil, err
		}
		off += int64(len(buf))

		wantSum := buf[0]
		body := buf[1:]
		var gotSum byte
		for _, b := range body {
			gotSum += b
		}
		if gotSum != wantSum {
			return h, nil, fmt.Errorf("sqz: member header checksum mismatch: got 0x%02X, want 0x%02X", gotSum, wantSum)
		}

		method := body[0] & 0x0F
		compSize := binary.LittleEndian.Uint32(body[1:5])
		origSize := binary.LittleEndian.Uint32(body[5:9])
		dosTime := binary.LittleEndian.Uint16(body[9:11])
		dosDate := binary.LittleEndian.Uint16(body[11:13])
		attr := body[13]
		wantCRC := binary.LittleEndian.Uint32(body[14:18])

		rawName := body[18:]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(rawName)), "\\", "/"), "/")
		if name == "" {
			return h, nil, fmt.Errorf("sqz: empty member filename")
		}

		dataOff := off
		nextOff := dataOff + int64(compSize)
		if nextOff > size {
			return h, nil, fmt.Errorf("sqz: member %q data exceeds archive bounds (%d > %d)", name, nextOff, size)
		}

		members = append(members, sqzMember{
			name:     name,
			method:   method,
			compSize: compSize,
			origSize: origSize,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			attr:     attr,
			crc32:    wantCRC,
			dataOff:  dataOff,
		})
		off = nextOff
	}

	return h, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < sqzArchiveHeaderSize+1 {
		return format.ProbeResult{}
	}
	var hdr [6]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:5], sqzMagic[:]) || hdr[5] < '1' || hdr[5] > '9' {
		return format.ProbeResult{}
	}
	if _, _, err := parseSQZ(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "HLSQZ" + string(hdr[5]),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseSQZ(r, size)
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
			Method:         methodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	hdr, members, err := parseSQZ(r, size)
	if err != nil {
		return err
	}
	if hdr.isEncrypted() {
		return fmt.Errorf("sqz: encrypted archives are not supported")
	}

	for _, m := range members {
		initCap, err := archiveutil.CheckOutputSize(int64(m.origSize), 0)
		if err != nil {
			return fmt.Errorf("sqz: %s: %w", m.name, err)
		}
		sr := io.NewSectionReader(r, m.dataOff, int64(m.compSize))
		var data []byte
		switch m.method {
		case sqzMethodStore:
			if m.compSize != m.origSize {
				return fmt.Errorf("sqz: stored member %q size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			data, err = archiveutil.AllocOutput(int64(m.origSize))
			if err != nil {
				return fmt.Errorf("sqz: %s: %w", m.name, err)
			}
			if _, err := io.ReadFull(sr, data); err != nil {
				return fmt.Errorf("sqz: read %s: %w", m.name, err)
			}
		case sqzMethodM4:
			var out bytes.Buffer
			if m.origSize > 0 {
				out.Grow(initCap)
				if err := decodeSQZM4(sr, &out, int64(m.origSize)); err != nil {
					return fmt.Errorf("sqz: decode %s: %w", m.name, err)
				}
			}
			data = out.Bytes()
		default:
			return fmt.Errorf("sqz: unsupported compression method %d for %q", m.method, m.name)
		}

		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("sqz: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}
		if gotCRC := crc32.ChecksumIEEE(data); gotCRC != m.crc32 {
			return fmt.Errorf("sqz: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

// sqzTree is a canonical MSB-first Huffman decoder matching SQZSFXJR's
// make_table/decode_c/decode_p implementation.
type sqzTree struct {
	single    bool
	singleVal int
	maxBits   int
	count     [17]int
	maxCode   [17]int
	valOffset [17]int
	symbols   []int
}

func buildSQZTree(lengths []int) (*sqzTree, error) {
	t := &sqzTree{}
	total := 0
	for _, l := range lengths {
		if l < 0 || l > 16 {
			return nil, fmt.Errorf("sqz: invalid Huffman code length %d", l)
		}
		if l > 0 {
			t.count[l]++
			if l > t.maxBits {
				t.maxBits = l
			}
			total++
		}
	}
	if total == 0 {
		return t, nil
	}
	t.symbols = make([]int, total)
	var offs [17]int
	idx := 0
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		t.maxCode[bits] = code + t.count[bits] - 1
		t.valOffset[bits] = idx - code
		offs[bits] = idx
		idx += t.count[bits]
		code = (code + t.count[bits]) << 1
	}
	for sym, l := range lengths {
		if l > 0 {
			t.symbols[offs[l]] = sym
			offs[l]++
		}
	}
	return t, nil
}

func (t *sqzTree) decode(br *bitreader.MSBReader) (int, error) {
	if t.single {
		return t.singleVal, nil
	}
	if t.maxBits == 0 {
		return 0, errors.New("sqz: decode from empty Huffman tree")
	}
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		b, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if t.count[bits] > 0 && code <= t.maxCode[bits] {
			return t.symbols[code+t.valOffset[bits]], nil
		}
	}
	return 0, errors.New("sqz: invalid Huffman code")
}

func readSQZSmallTree(br *bitreader.MSBReader, maxSyms, nBits, specialIdx int) (*sqzTree, error) {
	nc, err := br.ReadBits(nBits)
	if err != nil {
		return nil, err
	}
	n := int(nc)
	if n > maxSyms {
		return nil, fmt.Errorf("sqz: tree symbol count %d exceeds %d", n, maxSyms)
	}
	if n == 0 {
		v, err := br.ReadBits(nBits)
		if err != nil {
			return nil, err
		}
		return &sqzTree{single: true, singleVal: int(v)}, nil
	}
	lengths := make([]int, maxSyms)
	for i := 0; i < n; {
		l, err := br.ReadBits(3)
		if err != nil {
			return nil, err
		}
		length := int(l)
		if length == 7 {
			for {
				b, err := br.ReadBit()
				if err != nil {
					return nil, err
				}
				if b == 0 {
					break
				}
				length++
				if length > 16 {
					return nil, errors.New("sqz: Huffman code length exceeds 16")
				}
			}
		}
		lengths[i] = length
		i++
		if i == specialIdx {
			skip, err := br.ReadBits(2)
			if err != nil {
				return nil, err
			}
			i += int(skip)
		}
	}
	return buildSQZTree(lengths)
}

func readSQZLitTree(br *bitreader.MSBReader, meta *sqzTree) (*sqzTree, error) {
	const maxSyms = 511
	nc, err := br.ReadBits(9)
	if err != nil {
		return nil, err
	}
	n := int(nc)
	if n > maxSyms {
		return nil, fmt.Errorf("sqz: literal symbol count %d exceeds %d", n, maxSyms)
	}
	if n == 0 {
		v, err := br.ReadBits(9)
		if err != nil {
			return nil, err
		}
		return &sqzTree{single: true, singleVal: int(v)}, nil
	}
	lengths := make([]int, maxSyms)
	for i := 0; i < n; {
		sym, err := meta.decode(br)
		if err != nil {
			return nil, err
		}
		switch sym {
		case 0:
			i++
		case 1:
			extra, err := br.ReadBits(4)
			if err != nil {
				return nil, err
			}
			i += 3 + int(extra)
		case 2:
			skip := 20
			for {
				chunk, err := br.ReadBits(7)
				if err != nil {
					return nil, err
				}
				skip += int(chunk)
				if chunk != 0x7F {
					break
				}
			}
			i += skip
		default:
			lengths[i] = sym - 2
			i++
		}
	}
	return buildSQZTree(lengths)
}

// decodeSQZM4 decompresses SQZ Method 4 streams (32 KiB sliding window with
// trailing 64 bytes prefilled to 0x20, 14-bit block counts, canonical Huffman).
func decodeSQZM4(r io.Reader, w io.Writer, origLen int64) error {
	const winSize = 32768
	rb := ringbuf.New(winSize, 0x00, w, origLen)
	// SQZSFXJR @ 0x12EE: memset(window + 0x7FC0, 0x20, 0x40).
	for i := winSize - 64; i < winSize; i++ {
		rb.Buf[i] = 0x20
	}

	br := bitreader.NewMSB(r)

	for !rb.Done() {
		rawBlk, err := br.ReadBits(14)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		blockSize := int(rawBlk)
		if blockSize == 0 {
			blockSize = 65536
		}

		metaTree, err := readSQZSmallTree(br, 19, 5, 3)
		if err != nil {
			return err
		}
		litTree, err := readSQZLitTree(br, metaTree)
		if err != nil {
			return err
		}
		distTree, err := readSQZSmallTree(br, 31, 5, -1)
		if err != nil {
			return err
		}

		for rem := blockSize; rem > 0 && !rb.Done(); rem-- {
			sym, err := litTree.decode(br)
			if err != nil {
				return err
			}
			if sym < 256 {
				if err := rb.WriteByte(byte(sym)); err != nil {
					return err
				}
				continue
			}

			idx := sym - 256
			if idx < len(sqzLenExt) && sqzLenExt[idx] != 0 {
				extra, err := br.ReadBits(int(sqzLenExt[idx]))
				if err != nil {
					return err
				}
				idx = int(sqzLenBase[idx]) + int(extra)
			}
			length := idx + 3

			dIdx, err := distTree.decode(br)
			if err != nil {
				return err
			}
			dist := dIdx
			if dIdx < len(sqzDistExt) && sqzDistExt[dIdx] != 0 {
				extra, err := br.ReadBits(int(sqzDistExt[dIdx]))
				if err != nil {
					return err
				}
				dist = int(sqzDistBase[dIdx]) + int(extra)
			}

			if err := rb.CopyFromDist(dist+1, length); err != nil {
				return err
			}
		}
	}

	return nil
}

package arg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	argTagFile     = 0x00
	argTagEnd      = 0x01
	argEntryHdrSz  = 26 // 1 tag + 13 name + 2 time + 2 date + 4 orig + 4 comp
	argMaxTreeBits = 6  // max bits needed for Huffman depth (<= 63 bits)
	argMaxCodeLen  = 63
)

var (
	errInvalidArchive = errors.New("arg: invalid archive structure")
	errInvalidTree    = errors.New("arg: invalid static huffman tree")
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Igor Pavlov's 1994 DOS ARG v1.00.001
// archiver (.arg), supporting Empty, Store, Single-Byte RLE, and Static Huffman.
type Format struct{}

func (f *Format) ID() string           { return "arg" }
func (f *Format) Name() string         { return "ARG Archiver" }
func (f *Format) Extensions() []string { return []string{"arg"} }
func (f *Format) Headerless() bool     { return false }

type argEntry struct {
	name       string
	modTime    time.Time
	origSize   int64
	compSize   int64
	dataOffset int64
	method     string
}

type huffNode struct {
	isLeaf bool
	sym    byte
	next   [2]int16
}

type argBitReader struct {
	data  []byte
	pos   int
	cur   byte
	imask int // matches arg.c BFILE.iMask (0..8)
}

func (b *argBitReader) readBit() (int, error) {
	if (b.imask & 7) != 0 {
		b.cur >>= 1
	} else {
		if b.pos >= len(b.data) {
			return 0, io.ErrUnexpectedEOF
		}
		b.cur = b.data[b.pos]
		b.pos++
	}
	b.imask++
	return int(b.cur & 1), nil
}

func (b *argBitReader) readBits(n int) (int, error) {
	val := 0
	for i := 0; i < n; i++ {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		if bit != 0 {
			val |= 1 << uint(i)
		}
	}
	return val, nil
}

type floorElem struct {
	sym   byte
	floor int
}

// buildArgTree reads the 256 static Huffman code lengths (bitsPerLen bits each,
// LSB-first) and constructs the exact binary tree produced by arg.c's MakeTree/NextFloor.
func buildArgTree(br *argBitReader, bitsPerLen int) ([]huffNode, error) {
	if bitsPerLen < 1 || bitsPerLen > argMaxTreeBits {
		return nil, errInvalidTree
	}
	elems := make([]floorElem, 0, 256)
	for sym := 0; sym < 256; sym++ {
		fl, err := br.readBits(bitsPerLen)
		if err != nil {
			return nil, err
		}
		if fl > 0 {
			if fl > argMaxCodeLen {
				return nil, errInvalidTree
			}
			elems = append(elems, floorElem{sym: byte(sym), floor: fl})
		}
	}
	if len(elems) < 2 {
		return nil, errInvalidTree
	}

	sort.Slice(elems, func(i, j int) bool {
		if elems[i].floor != elems[j].floor {
			return elems[i].floor < elems[j].floor
		}
		return elems[i].sym < elems[j].sym
	})

	// Check exact Kraft completeness using canonical code space so malformed trees
	// cannot recurse deeply or leave dangling branches.
	maxFloor := elems[len(elems)-1].floor
	var kraft uint64
	target := uint64(1) << uint(maxFloor)
	for _, e := range elems {
		add := uint64(1) << uint(maxFloor-e.floor)
		if kraft > target-add {
			return nil, errInvalidTree
		}
		kraft += add
	}
	if kraft != target {
		return nil, errInvalidTree
	}

	nodes := make([]huffNode, 1, len(elems)*2)
	cur := 0
	var fill func(depth int, idx int) error
	fill = func(depth int, idx int) error {
		if cur < len(elems) && elems[cur].floor == depth {
			nodes[idx].isLeaf = true
			nodes[idx].sym = elems[cur].sym
			cur++
			return nil
		}
		if depth >= maxFloor {
			return errInvalidTree
		}
		leftIdx := len(nodes)
		nodes = append(nodes, huffNode{})
		rightIdx := len(nodes)
		nodes = append(nodes, huffNode{})
		nodes[idx].next[0] = int16(leftIdx)
		nodes[idx].next[1] = int16(rightIdx)
		if err := fill(depth+1, leftIdx); err != nil {
			return err
		}
		return fill(depth+1, rightIdx)
	}
	if err := fill(0, 0); err != nil {
		return nil, err
	}
	if cur != len(elems) {
		return nil, errInvalidTree
	}
	return nodes, nil
}

func validDOS83Name(raw []byte) (string, bool) {
	nul := bytes.IndexByte(raw, 0)
	if nul <= 0 || nul > 12 {
		return "", false
	}
	name := raw[:nul]
	dotPos := -1
	for i, c := range name {
		if c < 0x21 || c > 0x7E {
			return "", false
		}
		switch c {
		case '\\', '/', ':', '*', '?', '"', '<', '>', '|':
			return "", false
		case '.':
			if dotPos >= 0 {
				return "", false
			}
			dotPos = i
		}
	}
	if dotPos == 0 {
		return "", false
	}
	if dotPos < 0 {
		if len(name) > 8 {
			return "", false
		}
	} else {
		if dotPos > 8 || len(name)-dotPos-1 > 3 {
			return "", false
		}
	}
	return string(name), true
}

func parseArchive(r io.ReaderAt, size int64) ([]argEntry, error) {
	if size < argEntryHdrSz+1 {
		return nil, errInvalidArchive
	}

	var entries []argEntry
	var pos int64
	var hdr [argEntryHdrSz]byte

	for pos < size {
		var tag [1]byte
		if _, err := r.ReadAt(tag[:], pos); err != nil {
			return nil, err
		}
		if tag[0] == argTagEnd {
			if pos != size-1 || len(entries) == 0 {
				return nil, errInvalidArchive
			}
			return entries, nil
		}
		if tag[0] != argTagFile {
			return nil, errInvalidArchive
		}
		if pos+argEntryHdrSz >= size {
			return nil, errInvalidArchive
		}
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}

		name, ok := validDOS83Name(hdr[1:14])
		if !ok {
			return nil, errInvalidArchive
		}
		dosTime := binary.LittleEndian.Uint16(hdr[14:16])
		dosDate := binary.LittleEndian.Uint16(hdr[16:18])
		modTime := archtime.FromDOSParts(dosDate, dosTime)
		if modTime.IsZero() {
			return nil, errInvalidArchive
		}

		origSize := int64(binary.LittleEndian.Uint32(hdr[18:22]))
		compSize := int64(binary.LittleEndian.Uint32(hdr[22:26]))
		dataOff := pos + argEntryHdrSz
		if compSize < 0 || dataOff+compSize >= size {
			return nil, errInvalidArchive
		}

		var method string
		switch {
		case origSize == 0:
			if compSize != 0 {
				return nil, errInvalidArchive
			}
			method = "Store"
		case compSize == origSize:
			method = "Store"
		default:
			if compSize < 2 {
				return nil, errInvalidArchive
			}
			var stBuf [1]byte
			if _, err := r.ReadAt(stBuf[:], dataOff); err != nil {
				return nil, err
			}
			status := int(stBuf[0])
			if status == 0 {
				if compSize != 2 {
					return nil, errInvalidArchive
				}
				method = "RLE"
			} else {
				if compSize >= origSize || status > argMaxTreeBits {
					return nil, errInvalidArchive
				}
				tableBytes := (status*256 + 7) / 8
				if 1+int64(tableBytes) > compSize {
					return nil, errInvalidArchive
				}
				tbuf := make([]byte, tableBytes)
				if _, err := r.ReadAt(tbuf, dataOff+1); err != nil {
					return nil, err
				}
				if _, err := buildArgTree(&argBitReader{data: tbuf}, status); err != nil {
					return nil, err
				}
				method = "Huffman"
			}
		}

		entries = append(entries, argEntry{
			name:       name,
			modTime:    modTime,
			origSize:   origSize,
			compSize:   compSize,
			dataOffset: dataOff,
			method:     method,
		})
		pos = dataOff + compSize
	}

	return nil, errInvalidArchive
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "ARG 1.0"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	entries, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(entries))
	for i, e := range entries {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         e.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	entries, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, e := range entries {
		fe := format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.compSize,
			ModTime:        e.modTime,
			Method:         e.method,
		}
		plain, err := decodeEntry(r, e)
		if err != nil {
			return fmt.Errorf("arg: extract %q: %w", e.name, err)
		}
		if err := sink.WriteEntry(fe, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}

func decodeEntry(r io.ReaderAt, e argEntry) ([]byte, error) {
	if e.origSize == 0 {
		return nil, nil
	}
	if _, err := archiveutil.CheckOutputSize(e.origSize, 0); err != nil {
		return nil, err
	}
	if _, err := archiveutil.CheckOutputSize(e.compSize, 0); err != nil {
		return nil, err
	}
	comp := make([]byte, int(e.compSize))
	if _, err := r.ReadAt(comp, e.dataOffset); err != nil {
		return nil, err
	}
	if e.compSize == e.origSize {
		return comp, nil
	}
	if len(comp) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	status := int(comp[0])
	if status == 0 {
		return bytes.Repeat([]byte{comp[1]}, int(e.origSize)), nil
	}

	br := &argBitReader{data: comp[1:]}
	nodes, err := buildArgTree(br, status)
	if err != nil {
		return nil, err
	}

	out := make([]byte, int(e.origSize))
	for i := int64(0); i < e.origSize; i++ {
		idx := int16(0)
		for !nodes[idx].isLeaf {
			bit, err := br.readBit()
			if err != nil {
				return nil, err
			}
			idx = nodes[idx].next[bit]
		}
		out[i] = nodes[idx].sym
	}
	return out, nil
}

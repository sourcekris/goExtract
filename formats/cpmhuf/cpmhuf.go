// Package cpmhuf implements extraction for HI-TECH Software CP/M HUF
// (0x01BD) static Huffman archives.
package cpmhuf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicVal     = 0x01bd
	headerLen    = 10
	dirRecLen    = 13
	maxFiles     = 10000
	maxTreeDepth = 256
	maxNameLen   = 256
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for HI-TECH Software CP/M HUF archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "cpmhuf" }
func (f *Format) Name() string         { return "HI-TECH CP/M HUF Archive" }
func (f *Format) Extensions() []string { return []string{"huf"} }
func (f *Format) Headerless() bool     { return false }

type lsbBitReader struct {
	data    []byte
	bytePos int
	bitPos  uint
	curByte byte
}

func (b *lsbBitReader) seek(offset int) {
	b.bytePos = offset
	b.bitPos = 8
}

func (b *lsbBitReader) readBit() (byte, error) {
	if b.bitPos >= 8 {
		if b.bytePos >= len(b.data) {
			return 0, fmt.Errorf("cpmhuf: unexpected EOF")
		}
		b.curByte = b.data[b.bytePos]
		b.bytePos++
		b.bitPos = 0
	}
	bit := (b.curByte >> b.bitPos) & 1
	b.bitPos++
	return bit, nil
}

type huffNode struct {
	isLeaf bool
	ch     byte
	left   *huffNode // decode bit 1
	right  *huffNode // decode bit 0
}

func buildTree(br *lsbBitReader, charTable []byte, charIdx *int, depth int) (*huffNode, error) {
	if depth > maxTreeDepth {
		return nil, fmt.Errorf("cpmhuf: huffman tree too deep")
	}
	bit, err := br.readBit()
	if err != nil {
		return nil, err
	}
	if bit == 0 {
		if *charIdx >= len(charTable) {
			return nil, fmt.Errorf("cpmhuf: huffman leaf index out of range")
		}
		ch := charTable[*charIdx]
		*charIdx++
		return &huffNode{isLeaf: true, ch: ch}, nil
	}
	left, err := buildTree(br, charTable, charIdx, depth+1)
	if err != nil {
		return nil, err
	}
	right, err := buildTree(br, charTable, charIdx, depth+1)
	if err != nil {
		return nil, err
	}
	return &huffNode{left: left, right: right}, nil
}

func decodeChar(br *lsbBitReader, root *huffNode) (byte, error) {
	node := root
	for !node.isLeaf {
		bit, err := br.readBit()
		if err != nil {
			return 0, err
		}
		if bit == 1 {
			node = node.left
		} else {
			node = node.right
		}
		if node == nil {
			return 0, fmt.Errorf("cpmhuf: corrupted huffman tree")
		}
	}
	return node.ch, nil
}

type member struct {
	name          string
	contentSize   int64
	contentOffset int
	modeFlag      byte
}

type parsedArchive struct {
	data    []byte
	root    *huffNode
	members []member
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	if size < headerLen+dirRecLen {
		return nil, fmt.Errorf("cpmhuf: archive too short")
	}
	var hdr [headerLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint16(hdr[0:2]) != magicVal {
		return nil, fmt.Errorf("cpmhuf: invalid magic")
	}
	numFiles := int(binary.LittleEndian.Uint16(hdr[2:4]))
	numChars := int(binary.LittleEndian.Uint16(hdr[4:6]))
	dirOffset := int64(binary.LittleEndian.Uint32(hdr[6:10]))

	if numFiles <= 0 || numFiles > maxFiles {
		return nil, fmt.Errorf("cpmhuf: invalid file count %d", numFiles)
	}
	if numChars <= 0 || numChars > 256 {
		return nil, fmt.Errorf("cpmhuf: invalid symbol count %d", numChars)
	}
	treeStart := int64(headerLen + numChars)
	if dirOffset < treeStart || dirOffset+int64(numFiles)*dirRecLen > size {
		return nil, fmt.Errorf("cpmhuf: directory offset out of bounds")
	}

	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return nil, err
	}
	charTable := data[headerLen : headerLen+numChars]

	br := &lsbBitReader{data: data}
	br.seek(int(treeStart))
	charIdx := 0
	root, err := buildTree(br, charTable, &charIdx, 0)
	if err != nil {
		return nil, err
	}
	if charIdx != numChars {
		return nil, fmt.Errorf("cpmhuf: huffman tree leaf count mismatch (%d != %d)", charIdx, numChars)
	}
	if int64(br.bytePos) > dirOffset {
		return nil, fmt.Errorf("cpmhuf: huffman tree overlaps directory")
	}

	members := make([]member, 0, numFiles)
	seen := make(map[string]int)
	for i := 0; i < numFiles; i++ {
		off := int(dirOffset) + i*dirRecLen
		nameOff := int64(binary.LittleEndian.Uint32(data[off : off+4]))
		contentSize := int64(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		contentOff := int64(binary.LittleEndian.Uint32(data[off+8 : off+12]))
		modeFlag := data[off+12]

		if nameOff < treeStart || nameOff >= size {
			return nil, fmt.Errorf("cpmhuf: entry %d name offset out of bounds", i)
		}
		if contentOff < treeStart || (contentSize > 0 && contentOff >= size) || contentOff > size {
			return nil, fmt.Errorf("cpmhuf: entry %d content offset out of bounds", i)
		}

		br.seek(int(nameOff))
		var rawName []byte
		for {
			ch, err := decodeChar(br, root)
			if err != nil {
				return nil, fmt.Errorf("cpmhuf: entry %d filename decode: %w", i, err)
			}
			if ch == 0 {
				break
			}
			if ch < 0x20 || ch > 0x7e {
				return nil, fmt.Errorf("cpmhuf: entry %d non-printable filename byte 0x%02x", i, ch)
			}
			rawName = append(rawName, ch)
			if len(rawName) > maxNameLen {
				return nil, fmt.Errorf("cpmhuf: entry %d filename too long", i)
			}
		}
		name, err := archiveutil.CleanName(rawName)
		if err != nil || name == "" {
			return nil, fmt.Errorf("cpmhuf: entry %d invalid filename", i)
		}
		if n := seen[name]; n > 0 {
			name = fmt.Sprintf("%s_%d", name, n)
		}
		seen[name]++

		members = append(members, member{
			name:          name,
			contentSize:   contentSize,
			contentOffset: int(contentOff),
			modeFlag:      modeFlag,
		})
	}

	return &parsedArchive{
		data:    data,
		root:    root,
		members: members,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < headerLen+dirRecLen || size > 32<<20 {
		return format.ProbeResult{}
	}
	var sig [2]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint16(sig[:]) != magicVal {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	pa, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(pa.members))
	for i, m := range pa.members {
		out[i] = format.Entry{
			Name:   m.name,
			Size:   m.contentSize,
			Method: "Huffman",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	pa, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	br := &lsbBitReader{data: pa.data}
	for _, m := range pa.members {
		if _, err := archiveutil.CheckOutputSize(m.contentSize, 0); err != nil {
			return fmt.Errorf("cpmhuf: %s: %w", m.name, err)
		}
		br.seek(m.contentOffset)
		buf := make([]byte, m.contentSize)
		for j := int64(0); j < m.contentSize; j++ {
			ch, err := decodeChar(br, pa.root)
			if err != nil {
				return fmt.Errorf("cpmhuf: %s: %w", m.name, err)
			}
			buf[j] = ch
		}
		if err := sink.WriteEntry(format.Entry{
			Name:   m.name,
			Size:   m.contentSize,
			Method: "Huffman",
		}, bytes.NewReader(buf)); err != nil {
			return err
		}
	}
	return nil
}

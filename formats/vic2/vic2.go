// Package vic2 implements extraction for Vic2 / Vice Huffman + RLE compressed
// Amiga files ("Vic2" and "Vice").
package vic2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Vic2 / Vice Huffman+RLE files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "vic2" }
func (f *Format) Name() string         { return "Vic2 / Vice Huffman" }
func (f *Format) Extensions() []string { return []string{"vic2", "vice"} }
func (f *Format) Headerless() bool     { return false }

type vicHeader struct {
	isVic2     bool
	rawSize    int64
	packedSize int64 // includes 12-byte header for Vic2; total file size for Vice
}

type huffNode struct {
	left, right int // negative => -(sym + 1), 0 => unset
}

type huffTree struct {
	nodes []huffNode
}

func (t *huffTree) insert(length, bits uint32, sym byte) error {
	if length == 0 || length > 24 {
		return fmt.Errorf("vic2: invalid code length %d", length)
	}
	node := 0
	for b := int(length) - 1; b >= 0; b-- {
		bit := (bits >> uint(b)) & 1
		if b == 0 {
			if bit == 0 {
				t.nodes[node].left = -(int(sym) + 1)
			} else {
				t.nodes[node].right = -(int(sym) + 1)
			}
		} else {
			var next int
			if bit == 0 {
				next = t.nodes[node].left
				if next == 0 {
					next = len(t.nodes)
					t.nodes = append(t.nodes, huffNode{})
					t.nodes[node].left = next
				}
			} else {
				next = t.nodes[node].right
				if next == 0 {
					next = len(t.nodes)
					t.nodes = append(t.nodes, huffNode{})
					t.nodes[node].right = next
				}
			}
			if next < 0 {
				return fmt.Errorf("vic2: huffman tree collision")
			}
			node = next
		}
	}
	return nil
}

func (t *huffTree) decode(readBit func() (uint32, error)) (byte, error) {
	node := 0
	for {
		bit, err := readBit()
		if err != nil {
			return 0, err
		}
		var next int
		if bit == 0 {
			next = t.nodes[node].left
		} else {
			next = t.nodes[node].right
		}
		if next < 0 {
			return byte(-next - 1), nil
		}
		if next == 0 {
			return 0, fmt.Errorf("vic2: invalid huffman code")
		}
		node = next
	}
}

func parseTree(raw []byte) (*huffTree, error) {
	if len(raw) < 1024 {
		return nil, fmt.Errorf("vic2: truncated huffman table")
	}
	var table [511]uint16
	for i := 0; i < 511; i++ {
		table[i] = binary.BigEndian.Uint16(raw[2*i : 2*i+2])
	}
	tr := &huffTree{nodes: make([]huffNode, 1)}
	var branch func(node, length, bits uint32) error
	branch = func(node, length, bits uint32) error {
		if node >= 511 {
			return fmt.Errorf("vic2: tree node %d out of bounds", node)
		}
		tmp := uint32(table[node])
		if tmp&0x8000 != 0 {
			return tr.insert(length, bits, byte(tmp))
		}
		if tmp&1 != 0 || tmp >= 0x1FE {
			return fmt.Errorf("vic2: invalid internal tree entry 0x%04x", tmp)
		}
		length++
		if length > 24 {
			return fmt.Errorf("vic2: huffman depth > 24")
		}
		bits <<= 1
		tmp >>= 1
		if err := branch(tmp, length, bits); err != nil {
			return err
		}
		return branch(tmp+256, length, bits|1)
	}
	if err := branch(255, 0, 0); err != nil {
		return nil, err
	}
	return tr, nil
}

func parseHeader(r io.ReaderAt, size int64) (*vicHeader, error) {
	if size < 1032 {
		return nil, fmt.Errorf("vic2: file too short")
	}
	var hdr [12]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	switch string(hdr[0:4]) {
	case "Vic2":
		rawSize := int64(binary.BigEndian.Uint32(hdr[4:8]))
		payloadSize := int64(binary.BigEndian.Uint32(hdr[8:12]))
		packedSize := payloadSize + 12
		if rawSize == 0 || packedSize < 1036 || packedSize > size {
			return nil, fmt.Errorf("vic2: invalid sizes (raw=%d packed=%d file=%d)", rawSize, packedSize, size)
		}
		if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
			return nil, fmt.Errorf("vic2: %w", err)
		}
		return &vicHeader{isVic2: true, rawSize: rawSize, packedSize: packedSize}, nil

	case "Vice":
		// Validate the 1024-byte Huffman tree right in Probe to avoid false positives on "Vice".
		tbuf := make([]byte, 1024)
		if _, err := r.ReadAt(tbuf, 4); err != nil {
			return nil, err
		}
		if _, err := parseTree(tbuf); err != nil {
			return nil, err
		}
		return &vicHeader{isVic2: false, rawSize: -1, packedSize: size}, nil

	default:
		return nil, fmt.Errorf("vic2: invalid magic")
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "Vice"
	if h.isVic2 {
		v = "Vic2"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	low := strings.ToLower(base)
	for _, ext := range []string{".vic2", ".vice"} {
		if strings.HasSuffix(low, ext) && len(base) > len(ext) {
			return base[:len(base)-len(ext)]
		}
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	m := "Vice"
	if h.isVic2 {
		m = "Vic2"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.rawSize,
		CompressedSize: h.packedSize,
		Method:         m,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	dataStart := int64(4)
	if h.isVic2 {
		dataStart = 12
	}
	stream, err := archiveutil.ReadSlice(r, size, dataStart, h.packedSize-dataStart)
	if err != nil {
		return err
	}
	tr, err := parseTree(stream)
	if err != nil {
		return err
	}

	in, err := cruncher.NewForwardInput(stream, 1024, len(stream), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBitsBE32(1) }

	var out []byte
	if h.isVic2 {
		out = make([]byte, 0, h.rawSize)
		rleMarker, err := tr.decode(readBit)
		if err != nil {
			return fmt.Errorf("vic2: read RLE marker: %w", err)
		}
		for int64(len(out)) < h.rawSize {
			code, err := tr.decode(readBit)
			if err != nil {
				return fmt.Errorf("vic2: decode: %w", err)
			}
			if code == rleMarker {
				cnt, err := tr.decode(readBit)
				if err != nil {
					return fmt.Errorf("vic2: decode RLE count: %w", err)
				}
				if cnt != 0 {
					n := int(cnt) + 3
					val, err := tr.decode(readBit)
					if err != nil {
						return fmt.Errorf("vic2: decode RLE byte: %w", err)
					}
					if int64(len(out)+n) > h.rawSize {
						return fmt.Errorf("vic2: RLE overrun")
					}
					for i := 0; i < n; i++ {
						out = append(out, val)
					}
				} else {
					out = append(out, rleMarker)
				}
			} else {
				out = append(out, code)
			}
		}
	} else {
		for {
			cnt, err := tr.decode(readBit)
			if err != nil {
				return fmt.Errorf("vic2: vice decode count: %w", err)
			}
			if cnt == 0 {
				break
			}
			if cnt&0x80 != 0 {
				n := int(cnt & 0x7F)
				val, err := tr.decode(readBit)
				if err != nil {
					return fmt.Errorf("vic2: vice decode RLE byte: %w", err)
				}
				if _, err := archiveutil.CheckOutputSize(int64(len(out)+n), 0); err != nil {
					return fmt.Errorf("vic2: %w", err)
				}
				for i := 0; i < n; i++ {
					out = append(out, val)
				}
			} else {
				n := int(cnt)
				if _, err := archiveutil.CheckOutputSize(int64(len(out)+n), 0); err != nil {
					return fmt.Errorf("vic2: %w", err)
				}
				for i := 0; i < n; i++ {
					b, err := tr.decode(readBit)
					if err != nil {
						return fmt.Errorf("vic2: vice decode literal: %w", err)
					}
					out = append(out, b)
				}
			}
		}
	}

	m := "Vice"
	if h.isVic2 {
		m = "Vic2"
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: h.packedSize,
		Method:         m,
	}, bytes.NewReader(out))
}

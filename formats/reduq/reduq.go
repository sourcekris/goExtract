// Package reduq implements native extraction for Jacco Mintjes / Xanntia
// Software's ReDuq (.rdq) DOS single-file compressor (v1.1/v1.2 and v2.0/v2.1),
// using static 256-symbol LSB-first Huffman coding over scaled byte frequencies.
package reduq

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic          = "rdqx"
	v1HeaderSize   = 28  // 4("rdqx") + 4(float32 ver) + 12(name) + 8(float64 size)
	v2HeaderSize   = 144 // 4("rdqx") + 4(float32 ver) + 128(name) + 8(float64 size)
	freqTableSize  = 256
	maxHuffmanNode = 512
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for ReDuq (.rdq) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "reduq" }
func (f *Format) Name() string         { return "ReDuq Archive" }
func (f *Format) Extensions() []string { return []string{"rdq"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	version    float32
	variant    string
	name       string
	origSize   int64
	freqOff    int64
	payloadOff int64
}

func parseHeader(r io.ReaderAt, size int64) (header, error) {
	if size < v1HeaderSize+freqTableSize {
		return header{}, fmt.Errorf("reduq: file too short (%d bytes)", size)
	}
	var lead [8]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return header{}, err
	}
	if string(lead[0:4]) != magic {
		return header{}, fmt.Errorf("reduq: invalid magic %q", string(lead[0:4]))
	}
	ver := math.Float32frombits(binary.LittleEndian.Uint32(lead[4:8]))
	if math.IsNaN(float64(ver)) || math.IsInf(float64(ver), 0) || ver <= 0 || ver > 20 {
		return header{}, fmt.Errorf("reduq: unsupported version %v", ver)
	}

	var hdrSize int64
	var nameLen int
	var variant string
	if ver < 2.0 {
		hdrSize = v1HeaderSize
		nameLen = 12
		variant = fmt.Sprintf("v%.1f", ver)
	} else {
		hdrSize = v2HeaderSize
		nameLen = 128
		variant = fmt.Sprintf("v%.1f", ver)
	}
	if size < hdrSize+freqTableSize {
		return header{}, fmt.Errorf("reduq: truncated %s archive (%d bytes)", variant, size)
	}

	rawHdr, err := archiveutil.ReadSlice(r, size, 0, hdrSize)
	if err != nil {
		return header{}, err
	}

	rawName := strings.TrimRight(string(rawHdr[8:8+nameLen]), " \x00")
	cleanName, err := archiveutil.CleanName([]byte(rawName))
	if err != nil {
		return header{}, fmt.Errorf("reduq: invalid filename %q: %w", rawName, err)
	}

	sizeFloat := math.Float64frombits(binary.LittleEndian.Uint64(rawHdr[8+nameLen : hdrSize]))
	if math.IsNaN(sizeFloat) || math.IsInf(sizeFloat, 0) || sizeFloat < 0 || sizeFloat > float64(archiveutil.DefaultMaxMemberBytes) || math.Trunc(sizeFloat) != sizeFloat {
		return header{}, fmt.Errorf("reduq: invalid uncompressed size %v", sizeFloat)
	}
	origSize := int64(sizeFloat)
	if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
		return header{}, err
	}

	// Verify that the 256-byte frequency table has at least one non-zero symbol
	// when origSize > 0.
	if origSize > 0 {
		var freqs [freqTableSize]byte
		if _, err := r.ReadAt(freqs[:], hdrSize); err != nil {
			return header{}, err
		}
		anySym := false
		for _, b := range freqs {
			if b != 0 {
				anySym = true
				break
			}
		}
		if !anySym {
			return header{}, fmt.Errorf("reduq: empty frequency table for non-empty file")
		}
	}

	return header{
		version:    ver,
		variant:    variant,
		name:       cleanName,
		origSize:   origSize,
		freqOff:    hdrSize,
		payloadOff: hdrSize + freqTableSize,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    h.variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{
		{
			Name:           h.name,
			Size:           h.origSize,
			CompressedSize: size - h.payloadOff,
			Method:         "Huffman",
		},
	}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	var freqs [freqTableSize]byte
	if _, err := r.ReadAt(freqs[:], h.freqOff); err != nil {
		return err
	}
	payload, err := archiveutil.ReadSlice(r, size, h.payloadOff, size-h.payloadOff)
	if err != nil {
		return err
	}
	out, err := decompressHuffman(freqs[:], payload, int(h.origSize))
	if err != nil {
		return fmt.Errorf("reduq: %s: %w", h.name, err)
	}
	entry := format.Entry{
		Name:           h.name,
		Size:           int64(len(out)),
		CompressedSize: int64(len(payload)),
		Method:         "Huffman",
	}
	return sink.WriteEntry(entry, bytes.NewReader(out))
}

type huffNode struct {
	sym    byte
	left   int
	right  int
	weight int
	active bool
}

// decompressHuffman reconstructs ReDuq's 1-indexed Huffman tree from the
// 256-byte scaled frequency table and decodes LSB-first bits (bit 1 = left/first
// minimum, bit 0 = right/second minimum).
func decompressHuffman(freqs, stream []byte, origSize int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, err
	}

	var nodes [maxHuffmanNode]huffNode
	nNodes := 0 // 1-indexed: nodes[1..nNodes]
	activeCount := 0
	for sym := 0; sym < 256; sym++ {
		if freqs[sym] != 0 {
			nNodes++
			nodes[nNodes] = huffNode{
				sym:    byte(sym),
				weight: int(freqs[sym]),
				active: true,
			}
			activeCount++
		}
	}
	if activeCount == 0 {
		return nil, fmt.Errorf("empty Huffman frequency table")
	}

	// Single-symbol shortcut: root is a leaf, no bits are consumed.
	if activeCount == 1 {
		sym := nodes[1].sym
		for i := range out {
			out[i] = sym
		}
		return out, nil
	}

	findMin := func() int {
		best := 0
		bestW := 0
		for i := 1; i <= nNodes; i++ {
			if nodes[i].active {
				if best == 0 || nodes[i].weight < bestW {
					best = i
					bestW = nodes[i].weight
				}
			}
		}
		return best
	}

	for activeCount > 1 {
		a := findMin()
		nodes[a].active = false
		b := findMin()
		nodes[b].active = false
		nNodes++
		nodes[nNodes] = huffNode{
			left:   a,
			right:  b,
			weight: nodes[a].weight + nodes[b].weight,
			active: true,
		}
		activeCount--
	}

	root := nNodes
	pos := 0
	bitIdx := uint(0)
	var curByte byte

	for outPos := 0; outPos < origSize; outPos++ {
		node := root
		for nodes[node].left != 0 || nodes[node].right != 0 {
			if bitIdx == 0 {
				if pos >= len(stream) {
					return nil, fmt.Errorf("unexpected EOF in Huffman bitstream at %d/%d", outPos, origSize)
				}
				curByte = stream[pos]
				pos++
			}
			bit := (curByte >> bitIdx) & 1
			bitIdx = (bitIdx + 1) & 7
			if bit == 1 {
				node = nodes[node].left
			} else {
				node = nodes[node].right
			}
		}
		out[outPos] = nodes[node].sym
	}
	return out, nil
}

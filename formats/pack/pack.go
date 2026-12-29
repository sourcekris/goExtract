// Package pack implements extraction for classic Unix pack (.z) compressed files.
package pack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic0    = 0x1f
	magic1    = 0x1e
	magic1Old = 0x1f
	maxLevels = 24
	eofSym    = -1
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Unix pack (.z) files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "pack" }
func (f *Format) Name() string         { return "Unix pack (.z)" }
func (f *Format) Extensions() []string { return []string{"z"} }
func (f *Format) Headerless() bool     { return false }

type huffNode struct {
	left  int // -1 if none
	right int // -1 if none
	sym   int // -2 for internal node, -1 for EOF, 0..255 for literal byte
}

type packHeader struct {
	origSize uint32
	dataOff  int64
	nodes    []huffNode
	isOld    bool
	oldTree  []byte
}

func parseOldHeader(r io.ReaderAt, size int64) (*packHeader, error) {
	if size < 8 {
		return nil, fmt.Errorf("pack: old pack file too short")
	}
	var head [8]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	// PDP-11 middle-endian 32-bit original size.
	origSize := (uint32(binary.LittleEndian.Uint16(head[2:4])) << 16) | uint32(binary.LittleEndian.Uint16(head[4:6]))
	dictSize := int(binary.LittleEndian.Uint16(head[6:8]))
	if dictSize < 2 || dictSize > 2048 || dictSize%2 != 0 || int64(8+dictSize) > size {
		return nil, fmt.Errorf("pack: invalid old dictionary size %d", dictSize)
	}
	tree := make([]byte, dictSize)
	if _, err := r.ReadAt(tree, 8); err != nil {
		return nil, err
	}
	// Validate the binary tree DAG: every internal node must jump strictly forward
	// to an even offset inside tree.
	hasLeaf := false
	for idx := 0; idx < dictSize; idx += 2 {
		if tree[idx] == 0 {
			hasLeaf = true
			continue
		}
		l := idx + int(tree[idx])
		rt := idx + int(tree[idx+1])
		if l <= idx || rt <= idx || l >= dictSize || rt >= dictSize || l%2 != 0 || rt%2 != 0 {
			return nil, fmt.Errorf("pack: invalid old Huffman node at %d", idx)
		}
	}
	if !hasLeaf {
		return nil, fmt.Errorf("pack: old Huffman tree has no leaves")
	}
	return &packHeader{
		origSize: origSize,
		dataOff:  int64(8 + dictSize),
		isOld:    true,
		oldTree:  tree,
	}, nil
}

func parseHeader(r io.ReaderAt, size int64) (*packHeader, error) {
	if size < 6 {
		return nil, fmt.Errorf("pack: file too short")
	}
	var head [6]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if head[0] == magic0 && head[1] == magic1Old {
		return parseOldHeader(r, size)
	}
	if head[0] != magic0 || head[1] != magic1 {
		return nil, fmt.Errorf("pack: invalid magic")
	}
	origSize := binary.BigEndian.Uint32(head[2:6])
	if origSize == 0 {
		if size != 6 {
			return nil, fmt.Errorf("pack: unexpected trailing data for empty file")
		}
		return &packHeader{origSize: 0, dataOff: 6}, nil
	}
	if size < 8 {
		return nil, fmt.Errorf("pack: truncated tree header")
	}
	var depthBuf [1]byte
	if _, err := r.ReadAt(depthBuf[:], 6); err != nil {
		return nil, err
	}
	depth := int(depthBuf[0])
	if depth < 1 || depth > maxLevels {
		return nil, fmt.Errorf("pack: invalid tree depth %d", depth)
	}
	if int64(7+depth) > size {
		return nil, fmt.Errorf("pack: truncated level counts")
	}
	levelBytes := make([]byte, depth)
	if _, err := r.ReadAt(levelBytes, 7); err != nil {
		return nil, err
	}

	leaves := make([]int, depth)
	totalCodes := 0
	var kraft uint64
	fullKraft := uint64(1) << uint(depth)
	for lv := 0; lv < depth; lv++ {
		n := int(levelBytes[lv])
		if lv == depth-1 {
			n += 2
		}
		leaves[lv] = n
		totalCodes += n
		if totalCodes > 257 {
			return nil, fmt.Errorf("pack: too many Huffman symbols (%d)", totalCodes)
		}
		kraft += uint64(n) << uint(depth-1-lv)
		if kraft > fullKraft {
			return nil, fmt.Errorf("pack: oversubscribed Huffman tree")
		}
	}
	if kraft != fullKraft {
		return nil, fmt.Errorf("pack: incomplete Huffman tree")
	}

	storedLeaves := totalCodes - 1
	symOff := int64(7 + depth)
	if symOff+int64(storedLeaves) > size {
		return nil, fmt.Errorf("pack: truncated symbol table")
	}
	symBytes := make([]byte, storedLeaves)
	if _, err := r.ReadAt(symBytes, symOff); err != nil {
		return nil, err
	}

	type symEntry struct {
		sym int
		len int
	}
	entries := make([]symEntry, 0, totalCodes)
	pos := 0
	var seen [256]bool
	for lv := 0; lv < depth; lv++ {
		nStored := leaves[lv]
		if lv == depth-1 {
			nStored--
		}
		for k := 0; k < nStored; k++ {
			b := symBytes[pos]
			pos++
			if seen[b] {
				return nil, fmt.Errorf("pack: duplicate symbol 0x%02x in tree", b)
			}
			seen[b] = true
			entries = append(entries, symEntry{sym: int(b), len: lv + 1})
		}
		if lv == depth-1 {
			entries = append(entries, symEntry{sym: eofSym, len: lv + 1})
		}
	}

	// Build canonical Huffman tree with left-aligned branches (deark make_canonical_tree2).
	nodes := []huffNode{{left: -1, right: -1, sym: -2}}
	var prevCode uint64
	prevLen := 0
	count := 0
	for symLen := depth; symLen >= 1; symLen-- {
		for _, e := range entries {
			if e.len != symLen {
				continue
			}
			var code uint64
			if count == 0 {
				code = 0
			} else {
				code = (prevCode >> uint(prevLen-symLen)) + 1
			}
			prevCode = code
			prevLen = symLen
			count++

			cur := 0
			for bitIdx := symLen - 1; bitIdx >= 0; bitIdx-- {
				bit := (code >> uint(bitIdx)) & 1
				var next int
				if bit == 0 {
					next = nodes[cur].left
					if next == -1 {
						next = len(nodes)
						nodes = append(nodes, huffNode{left: -1, right: -1, sym: -2})
						nodes[cur].left = next
					}
				} else {
					next = nodes[cur].right
					if next == -1 {
						next = len(nodes)
						nodes = append(nodes, huffNode{left: -1, right: -1, sym: -2})
						nodes[cur].right = next
					}
				}
				cur = next
			}
			if nodes[cur].sym != -2 {
				return nil, fmt.Errorf("pack: Huffman code collision")
			}
			nodes[cur].sym = e.sym
		}
	}

	return &packHeader{
		origSize: origSize,
		dataOff:  symOff + int64(storedLeaves),
		nodes:    nodes,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func outputName(sourceName string) string {
	base := filepath.Base(sourceName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".z") && len(base) > 2 {
		return base[:len(base)-2]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(hdr.origSize),
		CompressedSize: size - hdr.dataOff,
		Method:         "Pack",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	name := outputName(opts.OriginalName)
	if hdr.origSize == 0 {
		return sink.WriteEntry(format.Entry{
			Name:           name,
			Size:           0,
			CompressedSize: 0,
			Method:         "Pack",
		}, bytes.NewReader(nil))
	}

	out, err := archiveutil.AllocOutput(int64(hdr.origSize))
	if err != nil {
		return fmt.Errorf("pack: %w", err)
	}
	compData, err := archiveutil.ReadSlice(r, size, hdr.dataOff, size-hdr.dataOff)
	if err != nil {
		return fmt.Errorf("pack: read compressed data: %w", err)
	}

	if hdr.isOld {
		tree := hdr.oldTree
		idx := 0
		outPos := uint32(0)
		for p := 0; p < len(compData) && outPos < hdr.origSize; p += 2 {
			var word uint16
			if p+1 < len(compData) {
				word = binary.LittleEndian.Uint16(compData[p : p+2])
			} else {
				word = uint16(compData[p])
			}
			for bi := 0; bi < 16 && outPos < hdr.origSize; bi++ {
				bit := int((word >> uint(15-bi)) & 1)
				if idx+1 >= len(tree) {
					return fmt.Errorf("pack: old tree index out of bounds")
				}
				idx += int(tree[idx+bit])
				if idx+1 >= len(tree) {
					return fmt.Errorf("pack: old tree target out of bounds")
				}
				if tree[idx] == 0 {
					out[outPos] = tree[idx+1]
					outPos++
					idx = 0
				}
			}
		}
		if outPos != hdr.origSize {
			return fmt.Errorf("pack: old pack truncated (%d of %d bytes)", outPos, hdr.origSize)
		}
		return sink.WriteEntry(format.Entry{
			Name:           name,
			Size:           int64(hdr.origSize),
			CompressedSize: int64(len(compData)),
			Method:         "Pack (old)",
		}, bytes.NewReader(out))
	}

	nodes := hdr.nodes
	bytePos := 0
	bitPos := 0
	nextSym := func() (int, error) {
		cur := 0
		for {
			if bytePos >= len(compData) {
				return 0, io.ErrUnexpectedEOF
			}
			bit := (compData[bytePos] >> uint(7-bitPos)) & 1
			bitPos++
			if bitPos == 8 {
				bitPos = 0
				bytePos++
			}
			if bit == 0 {
				cur = nodes[cur].left
			} else {
				cur = nodes[cur].right
			}
			if cur < 0 || cur >= len(nodes) {
				return 0, fmt.Errorf("pack: invalid Huffman code")
			}
			if nodes[cur].sym != -2 {
				return nodes[cur].sym, nil
			}
		}
	}

	for i := uint32(0); i < hdr.origSize; i++ {
		sym, err := nextSym()
		if err != nil {
			return fmt.Errorf("pack: decode byte %d: %w", i, err)
		}
		if sym == eofSym {
			return fmt.Errorf("pack: unexpected EOF code at byte %d of %d", i, hdr.origSize)
		}
		out[i] = byte(sym)
	}
	if sym, err := nextSym(); err != nil || sym != eofSym {
		return fmt.Errorf("pack: missing EOF terminator")
	}

	return sink.WriteEntry(format.Entry{
		Name:           name,
		Size:           int64(hdr.origSize),
		CompressedSize: int64(len(compData)),
		Method:         "Pack",
	}, bytes.NewReader(out))
}

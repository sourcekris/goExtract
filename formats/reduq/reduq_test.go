package reduq

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestRDQ(ver float32, name string, data []byte) []byte {
	var freqs [256]byte
	counts := make([]int, 256)
	maxCnt := 0
	for _, b := range data {
		counts[b]++
		if counts[b] > maxCnt {
			maxCnt = counts[b]
		}
	}
	for i, c := range counts {
		if c > 0 {
			v := c
			if maxCnt > 255 {
				v = (c*254)/maxCnt + 1
			}
			freqs[i] = byte(v)
		}
	}

	// Build identical Huffman tree to assign LSB-first bitstrings.
	var nodes [maxHuffmanNode]huffNode
	nNodes := 0
	activeCount := 0
	symNode := make(map[byte]int)
	for sym := 0; sym < 256; sym++ {
		if freqs[sym] != 0 {
			nNodes++
			nodes[nNodes] = huffNode{sym: byte(sym), weight: int(freqs[sym]), active: true}
			symNode[byte(sym)] = nNodes
			activeCount++
		}
	}
	findMin := func() int {
		best := 0
		bestW := 0
		for i := 1; i <= nNodes; i++ {
			if nodes[i].active && (best == 0 || nodes[i].weight < bestW) {
				best = i
				bestW = nodes[i].weight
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
		nodes[nNodes] = huffNode{left: a, right: b, weight: nodes[a].weight + nodes[b].weight, active: true}
		activeCount--
	}

	codes := make(map[byte][]byte)
	var walk func(n int, path []byte)
	walk = func(n int, path []byte) {
		if nodes[n].left == 0 && nodes[n].right == 0 {
			cp := make([]byte, len(path))
			copy(cp, path)
			codes[nodes[n].sym] = cp
			return
		}
		walk(nodes[n].left, append(path, 1))
		walk(nodes[n].right, append(path, 0))
	}
	if nNodes > 0 {
		walk(nNodes, nil)
	}

	var payload bytes.Buffer
	var cur byte
	bitIdx := uint(0)
	for _, b := range data {
		for _, bit := range codes[b] {
			if bit == 1 {
				cur |= 1 << bitIdx
			}
			bitIdx++
			if bitIdx == 8 {
				payload.WriteByte(cur)
				cur = 0
				bitIdx = 0
			}
		}
	}
	if bitIdx > 0 {
		payload.WriteByte(cur)
	}

	var out bytes.Buffer
	out.WriteString(magic)
	_ = binary.Write(&out, binary.LittleEndian, math.Float32bits(ver))
	nameLen := 12
	if ver >= 2.0 {
		nameLen = 128
	}
	nameField := bytes.Repeat([]byte{' '}, nameLen)
	copy(nameField, name)
	out.Write(nameField)
	_ = binary.Write(&out, binary.LittleEndian, math.Float64bits(float64(len(data))))
	out.Write(freqs[:])
	out.Write(payload.Bytes())
	return out.Bytes()
}

func TestReDuqV1AndV2RoundTrip(t *testing.T) {
	payload := []byte("ReDuq static Huffman round-trip test payload with repeating symbols AAAAAABBBBBCCCC!")
	for _, tc := range []struct {
		ver     float32
		name    string
		variant string
	}{
		{1.1, "TEST.TXT", "v1.1"},
		{2.0, "long_v2_filename.txt", "v2.0"},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			arc := buildTestRDQ(tc.ver, tc.name, payload)
			f := New()
			r := bytes.NewReader(arc)
			pr := f.Probe(r, int64(len(arc)))
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.variant {
				t.Fatalf("Probe = %+v, want Exact %s", pr, tc.variant)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract failed: %v", err)
			}
			if !bytes.Equal(sink.Files[tc.name], payload) {
				t.Fatalf("extracted mismatch")
			}
		})
	}
}

func TestReDuqSingleSymbolAndTruncatedNoPanic(t *testing.T) {
	single := bytes.Repeat([]byte{'Z'}, 64)
	arc := buildTestRDQ(2.0, "SINGLE.BIN", single)
	f := New()
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("single-symbol Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["SINGLE.BIN"], single) {
		t.Fatalf("single-symbol content mismatch")
	}

	arc2 := buildTestRDQ(1.1, "FUZZ.TXT", []byte("Hello ReDuq fuzz test"))
	for i := 0; i < len(arc2); i++ {
		tr := bytes.NewReader(arc2[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

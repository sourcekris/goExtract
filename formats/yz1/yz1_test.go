package yz1

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/sourcekris/goExtract/pkg/format"
)

type bitWriter struct {
	buf   []byte
	cur   byte
	nBits uint8
}

func (w *bitWriter) writeBits(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.cur = (w.cur << 1) | byte((val>>uint(i))&1)
		w.nBits++
		if w.nBits == 8 {
			w.buf = append(w.buf, w.cur)
			w.cur = 0
			w.nBits = 0
		}
	}
}

func (w *bitWriter) flush() []byte {
	if w.nBits > 0 {
		w.buf = append(w.buf, w.cur<<uint(8-w.nBits))
		w.cur = 0
		w.nBits = 0
	}
	// Pad a few trailing zero bytes so 32-bit lookahead shifts cleanly.
	w.buf = append(w.buf, 0, 0, 0, 0)
	return w.buf
}

type testFile struct {
	name    string
	modTime uint32
	data    []byte
}

// buildSyntheticYZ1 builds a valid DeepFreezer .yz1 archive exercising literal
// codes, explicit-length backrefs, reused-length + slot-rescue backrefs,
// escape-length (127) backrefs, and multi-chunk batching.
func buildSyntheticYZ1(files []testFile, encrypted bool) []byte {
	// Build uncompressed directory block: BE32 sizes, BE32 mtimes, NUL-terminated names.
	var dir bytes.Buffer
	var totalFiles int64
	var maxFile int64
	for _, f := range files {
		_ = binary.Write(&dir, binary.BigEndian, uint32(len(f.data)))
		sz := int64(len(f.data))
		totalFiles += sz
		if sz > maxFile {
			maxFile = sz
		}
	}
	for _, f := range files {
		_ = binary.Write(&dir, binary.BigEndian, f.modTime)
	}
	for _, f := range files {
		dir.WriteString(f.name)
		dir.WriteByte(0)
	}
	dirBytes := dir.Bytes()

	// Uniform 5-bit weights (10 for all 768 main symbols, 7 for all 128 length symbols)
	// produce a valid canonical tree via buildHuffCodes.
	mainWeights := make([]uint32, mainSymCount)
	for i := range mainWeights {
		mainWeights[i] = 10
	}
	lenWeights := make([]uint32, lenSymCount)
	for i := range lenWeights {
		lenWeights[i] = 7
	}
	mainCodes, mainBitLens := buildHuffCodes(mainWeights)
	lenCodes, lenBitLens := buildHuffCodes(lenWeights)

	var bw bitWriter
	for _, wt := range mainWeights {
		bw.writeBits(wt, 5)
	}
	for _, wt := range lenWeights {
		bw.writeBits(wt, 5)
	}

	writeMain := func(sym int) {
		bl := int(mainBitLens[sym])
		bw.writeBits(mainCodes[sym]>>uint(32-bl), bl)
	}
	writeLen := func(l int) {
		if l < lenSymCount-1 {
			bl := int(lenBitLens[l])
			bw.writeBits(lenCodes[l]>>uint(32-bl), bl)
			return
		}
		// Escape symbol 127 + 5-bit width (-1) + raw bits.
		escBL := int(lenBitLens[lenSymCount-1])
		bw.writeBits(lenCodes[lenSymCount-1]>>uint(32-escBL), escBL)
		bits := 1
		for (1 << uint(bits)) <= l {
			bits++
		}
		bw.writeBits(uint32(bits-1), 5)
		bw.writeBits(uint32(l), bits)
	}

	// encodeChunk encodes raw using literals and greedy order-1 context matches,
	// exercising both explicit-length (<256), reused-length (256..511), and escape (>=127) lengths.
	encodeChunk := func(raw []byte) {
		var posTable [256 * ringSlots]int
		var lenTable [256 * ringSlots]int
		var cursor [256]uint16
		var count [256]uint16

		outPos := 0
		prevPos := 0
		for outPos < len(raw) {
			bestLen := 1
			bestSlot := -1
			reuseLen := false

			if outPos > 0 {
				pb := int(raw[prevPos])
				base := pb * ringSlots
				cur := int(cursor[pb])
				for rel := 0; rel < ringSlots; rel++ {
					slot := (cur + rel) % ringSlots
					sp := posTable[base+slot]
					if sp == 0 {
						continue
					}
					// Check reused-length exact match first.
					rl := lenTable[base+slot]
					if rl >= 2 && outPos+rl <= len(raw) && rl > bestLen {
						ok := true
						for k := 0; k < rl; k++ {
							if raw[sp+k] != raw[outPos+k] {
								ok = false
								break
							}
						}
						if ok {
							bestLen = rl
							bestSlot = rel
							reuseLen = true
						}
					}
					// Check explicit-length match.
					ml := 0
					for outPos+ml < len(raw) && raw[sp+ml] == raw[outPos+ml] {
						ml++
					}
					if ml >= 2 && ml > bestLen {
						bestLen = ml
						bestSlot = rel
						reuseLen = false
					}
				}
			}

			if bestSlot >= 0 {
				if reuseLen {
					pb := int(raw[prevPos])
					base := pb * ringSlots
					cur := int(cursor[pb])
					slot := (cur + bestSlot) % ringSlots
					writeMain(ringSlots + bestSlot)
					if oldest := posTable[base+cur]; oldest != 0 {
						posTable[base+slot] = oldest
						lenTable[base+slot] = lenTable[base+cur]
					}
				} else {
					writeMain(bestSlot)
					writeLen(bestLen - 2)
				}
				outPos += bestLen
			} else {
				writeMain(2*ringSlots + int(raw[outPos]))
				outPos++
			}

			if prevPos < outPos-1 {
				b := int(raw[prevPos])
				c := cursor[b]
				idx := b*ringSlots + int(c)
				posTable[idx] = prevPos + 1
				lenTable[idx] = bestLen
				c++
				if c > count[b] {
					count[b] = c
				}
				cursor[b] = c % ringSlots
				prevPos = outPos - 1
			}
		}
	}

	// Encode directory block first.
	encodeChunk(dirBytes)

	// Group files into maxFile-sized batches exactly like DeepFreezer.
	i := 0
	for i < len(files) {
		var batch bytes.Buffer
		for i < len(files) && int64(batch.Len()+len(files[i].data)) <= maxFile {
			batch.Write(files[i].data)
			i++
		}
		if batch.Len() > 0 {
			encodeChunk(batch.Bytes())
		}
	}

	var out bytes.Buffer
	out.WriteString("yz0106")
	if encrypted {
		out.WriteByte('4') // bit 2 set => password-protected
	} else {
		out.WriteByte('0')
	}
	out.WriteByte('0')
	_ = binary.Write(&out, binary.BigEndian, uint32(int64(len(dirBytes))+totalFiles))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(dirBytes)))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(files)))
	out.Write(bw.flush())
	return out.Bytes()
}

type memSink struct {
	files map[string][]byte
	times map[string]time.Time
}

func newMemSink() *memSink {
	return &memSink{
		files: make(map[string][]byte),
		times: make(map[string]time.Time),
	}
}

func (s *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.files[e.Name] = b
	s.times[e.Name] = e.ModTime
	return nil
}

func TestYZ1RoundTripAllCodePaths(t *testing.T) {
	// Include:
	// - Subdirectory with backslash separator
	// - Long run (>200 bytes) to exercise escape-length (127) & RLE overlapping copy
	// - Repeated patterns to exercise explicit-length & reused-length + slot rescue
	// - Multiple files exceeding maxFileSize in total to exercise multi-chunk batching
	// - Zero-byte file
	longRep := bytes.Repeat([]byte("ABCDEFGH"), 40) // 320 bytes
	mixed := append(bytes.Repeat([]byte("DeepFreezer YZ1 test! "), 20), bytes.Repeat([]byte{0x41}, 180)...)
	ts := uint32(969321600) // 2000-09-19 UTC

	files := []testFile{
		{name: `sub\alpha.txt`, modTime: ts, data: longRep},
		{name: `sub\deep\beta.bin`, modTime: ts + 60, data: mixed},
		{name: `empty.txt`, modTime: ts, data: nil},
		{name: `gamma.txt`, modTime: ts + 120, data: bytes.Repeat([]byte("YZ1 multi-chunk batching works! "), 15)},
	}

	raw := buildSyntheticYZ1(files, false)
	f := New()
	r := bytes.NewReader(raw)
	pr := f.Probe(r, int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "YZ1 v1.06" {
		t.Fatalf("Probe = %+v, want Exact / YZ1 v1.06", pr)
	}

	entries, err := f.List(r, int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != len(files) {
		t.Fatalf("List count = %d, want %d", len(entries), len(files))
	}

	sink := newMemSink()
	if err := f.Extract(r, int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}

	wantNames := []string{"sub/alpha.txt", "sub/deep/beta.bin", "empty.txt", "gamma.txt"}
	for idx, wn := range wantNames {
		got, ok := sink.files[wn]
		if !ok {
			t.Fatalf("missing extracted file %q", wn)
		}
		if !bytes.Equal(got, files[idx].data) {
			t.Fatalf("content mismatch for %q (got %d B, want %d B)", wn, len(got), len(files[idx].data))
		}
	}
	if !sink.times["sub/alpha.txt"].Equal(time.Unix(int64(ts), 0).UTC()) {
		t.Fatalf("timestamp mismatch: got %v", sink.times["sub/alpha.txt"])
	}
}

func TestNormalizeYZPathShiftJIS(t *testing.T) {
	// Shift-JIS "表" is 0x95 0x5C (trail byte 0x5C == '\'); must NOT be split into '/'.
	in := []byte{'d', 'i', 'r', '\\', 0x95, 0x5C, '.', 't', 'x', 't'}
	got := normalizeYZPath(in)
	want := string([]byte{'d', 'i', 'r', '/', 0x95, 0x5C, '.', 't', 'x', 't'})
	if got != want {
		t.Fatalf("normalizeYZPath = %x, want %x", []byte(got), []byte(want))
	}
}

func TestYZ1ErrorCases(t *testing.T) {
	f := New()

	// Encrypted archive identified by Probe, cleanly rejected by List/Extract.
	enc := buildSyntheticYZ1([]testFile{{name: "a.txt", data: []byte("secret")}}, true)
	pr := f.Probe(bytes.NewReader(enc), int64(len(enc)))
	if pr.Confidence != format.ConfidenceExact || !strings.Contains(pr.Variant, "Encrypted") {
		t.Fatalf("Probe encrypted = %+v", pr)
	}
	if err := f.Extract(bytes.NewReader(enc), int64(len(enc)), newMemSink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("expected encrypted error, got %v", err)
	}

	// Corrupt / truncated inputs never panic and fail Probe.
	for _, sample := range [][]byte{
		nil,
		[]byte("yz01"),
		[]byte("yz010600\x00\x00\x00\x10\x00\x00\x00\x10\x00\x00\x00\x01"),
		append([]byte("yz010600\x00\x00\x00\x20\x00\x00\x00\x10\x00\x00\x00\x01"), bytes.Repeat([]byte{0xFF}, 600)...),
	} {
		if pr := f.Probe(bytes.NewReader(sample), int64(len(sample))); pr.Confidence != format.ConfidenceNone {
			t.Fatalf("expected Probe reject on corrupt sample len=%d, got %+v", len(sample), pr)
		}
	}
}

package pack

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodePack(data []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{magic0, magic1})
	var sz [4]byte
	binary.BigEndian.PutUint32(sz[:], uint32(len(data)))
	buf.Write(sz[:])
	if len(data) == 0 {
		return buf.Bytes()
	}

	seen := make(map[byte]bool)
	var syms []byte
	for _, b := range data {
		if !seen[b] {
			seen[b] = true
			syms = append(syms, b)
		}
	}

	depth := len(syms)
	buf.WriteByte(byte(depth))
	for lv := 0; lv < depth-1; lv++ {
		buf.WriteByte(1)
	}
	buf.WriteByte(0) // +2 bias => 2 leaves (last sym + EOF)
	buf.Write(syms)

	codes := make(map[int]uint64)
	lens := make(map[int]int)
	codes[int(syms[depth-1])] = 0
	lens[int(syms[depth-1])] = depth
	codes[eofSym] = 1
	lens[eofSym] = depth
	prevCode := uint64(1)
	prevLen := depth
	for lv := depth - 2; lv >= 0; lv-- {
		symLen := lv + 1
		code := (prevCode >> uint(prevLen-symLen)) + 1
		codes[int(syms[lv])] = code
		lens[int(syms[lv])] = symLen
		prevCode = code
		prevLen = symLen
	}

	var curByte byte
	bitsUsed := 0
	writeCode := func(sym int) {
		c := codes[sym]
		l := lens[sym]
		for i := l - 1; i >= 0; i-- {
			curByte = (curByte << 1) | byte((c>>uint(i))&1)
			bitsUsed++
			if bitsUsed == 8 {
				buf.WriteByte(curByte)
				curByte = 0
				bitsUsed = 0
			}
		}
	}
	for _, b := range data {
		writeCode(int(b))
	}
	writeCode(eofSym)
	if bitsUsed > 0 {
		curByte <<= uint(8 - bitsUsed)
		buf.WriteByte(curByte)
	}
	return buf.Bytes()
}

func TestPackRoundTrip(t *testing.T) {
	payload := []byte("HELLO PACK WORLD! HELLO PACK!")
	arc := encodePack(payload)

	f := New()
	r := bytes.NewReader(arc)
	res := f.Probe(r, int64(len(arc)))
	if res.Confidence < format.ConfidenceExact {
		t.Fatalf("Probe failed: res=%+v", res)
	}

	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{OriginalName: "readme.txt.z"})
	if err != nil || len(entries) != 1 || entries[0].Size != int64(len(payload)) {
		t.Fatalf("List unexpected: entries=%+v err=%v", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{OriginalName: "readme.txt.z"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	got, ok := sink.Files["readme.txt"]
	if !ok {
		t.Fatalf("expected readme.txt, got keys %v", sink.Files)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", got, payload)
	}
}

func TestPackEmpty(t *testing.T) {
	arc := encodePack(nil)
	f := New()
	r := bytes.NewReader(arc)
	if res := f.Probe(r, int64(len(arc))); res.Confidence == format.ConfidenceNone {
		t.Fatalf("Probe empty failed: res=%+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{OriginalName: "empty.z"}); err != nil {
		t.Fatalf("Extract empty failed: %v", err)
	}
	if got, ok := sink.Files["empty"]; !ok || len(got) != 0 {
		t.Fatalf("expected empty file, got ok=%v len=%d", ok, len(got))
	}
}

func TestPackRejectsGarbage(t *testing.T) {
	f := New()
	bad := []byte{magic0, magic1, 0, 0, 0, 10, 2, 1, 1, 'A', 'B', 'C'}
	if res := f.Probe(bytes.NewReader(bad), int64(len(bad))); res.Confidence != format.ConfidenceNone {
		t.Fatalf("expected Probe reject for bad tree, got res=%+v", res)
	}
}

func TestPackOldV7RoundTrip(t *testing.T) {
	// Minimal 2-symbol old Unix V7 pack (0x1F 0x1F):
	// Node 0 (root): bit 0 -> +2 (leaf 'A'), bit 1 -> +4 (leaf 'B')
	// Tree bytes: [2, 4, 0, 'A', 0, 'B'] (dictSize = 6)
	// Payload: "ABBAABBA" (8 bytes -> bits 0,1,1,0,0,1,1,0 = 0x6600 in 16-bit LE word: 00 66)
	var arc bytes.Buffer
	arc.Write([]byte{magic0, magic1Old})
	// PDP-11 middle-endian origSize = 8 (hi16=0, lo16=8)
	arc.Write([]byte{0x00, 0x00, 0x08, 0x00})
	// dictSize = 6 (LE16)
	arc.Write([]byte{0x06, 0x00})
	// Binary tree
	arc.Write([]byte{2, 4, 0, 'A', 0, 'B'})
	// 16-bit LE word whose MSB-first bits are 01100110_00000000 (0x6600 -> LE: 0x00, 0x66)
	arc.Write([]byte{0x00, 0x66})

	raw := arc.Bytes()
	f := New()
	if res := f.Probe(bytes.NewReader(raw), int64(len(raw))); res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(old pack) = %+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{OriginalName: "old.txt.z"}); err != nil {
		t.Fatalf("Extract(old pack) error: %v", err)
	}
	if string(sink.Files["old.txt"]) != "ABBAABBA" {
		t.Fatalf("old pack output = %q, want ABBAABBA", sink.Files["old.txt"])
	}
}

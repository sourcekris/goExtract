package abe

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const safeAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func formatABELine(seq int, body string) (string, int) {
	sum := 0
	for i := 0; i < len(body); i++ {
		sum += int(body[i])
	}
	c0 := safeAlphabet[31+(seq/(64*64))]
	c1 := safeAlphabet[(seq/64)%64]
	c2 := safeAlphabet[seq%64]
	c3 := safeAlphabet[sum%64]
	return fmt.Sprintf("%c%c%c%c%s", c0, c1, c2, c3, body), sum
}

func TestABE2RoundTrip(t *testing.T) {
	f := New()
	want := []byte("Hello ABE2!\n")

	// Identity mapping for ABE2: byte b (0..255) -> set b/64, idx b%64.
	var sb strings.Builder
	sb.WriteString(";ABE ASCII-Binary-Encoding\n")
	seq := 1
	emit := func(body string) int {
		ln, sum := formatABELine(seq, body)
		seq++
		sb.WriteString(ln + "\n")
		return sum
	}
	emit("##S1000,1000,1000,ABE2")
	emit("$$uname=hello.txt")
	emit(fmt.Sprintf("$$size=%d", len(want)))
	for row := 0; row < 8; row++ {
		var m strings.Builder
		m.WriteString(`""`)
		m.WriteByte(safeAlphabet[row])
		base := row * 32
		for i := 0; i < 16; i++ {
			b0 := base + i*2
			b1 := base + i*2 + 1
			m.WriteByte(safeAlphabet[b0%64])
			m.WriteByte(safeAlphabet[b1%64])
			setby := (b0/64)*4 + (b1 / 64)
			m.WriteByte(safeAlphabet[setby])
		}
		emit(m.String())
	}
	// Encode want using ABE2 single-char (set 0) and '+', ',', '-' (sets 1..3).
	var enc strings.Builder
	for _, b := range want {
		set := int(b) / 64
		idx := int(b) % 64
		if set > 0 {
			enc.WriteByte(byte('+' + set - 1))
		}
		enc.WriteByte(safeAlphabet[idx])
	}
	dataSum := emit(enc.String()) % csumMod
	emit(fmt.Sprintf("$$filecrc32=%d", crc32.ChecksumIEEE(want)))
	emit(fmt.Sprintf("##E%d", dataSum))

	raw := []byte(sb.String())
	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "ABE2" {
		t.Fatalf("Probe = %+v, want Exact ABE2", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "hello.txt" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["hello.txt"], want) {
		t.Fatalf("got %q want %q", sink.Files["hello.txt"], want)
	}
}

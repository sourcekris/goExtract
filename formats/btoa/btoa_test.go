package btoa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeBtoaOld(name string, data []byte) []byte {
	var sb strings.Builder
	if name != "" {
		sb.WriteString("xbtoa Begin " + name + "\n")
	} else {
		sb.WriteString("xbtoa Begin\n")
	}
	padded := append([]byte(nil), data...)
	for len(padded)%4 != 0 {
		padded = append(padded, 0)
	}
	var ceor, csum, crot uint32
	for _, c := range padded {
		ceor ^= uint32(c)
		csum += uint32(c) + 1
		if crot&0x80000000 != 0 {
			crot = (crot << 1) + 1
		} else {
			crot <<= 1
		}
		crot += uint32(c)
	}
	for i := 0; i < len(padded); i += 4 {
		v := binary.BigEndian.Uint32(padded[i : i+4])
		if v == 0 {
			sb.WriteByte('z')
			continue
		}
		var d [5]byte
		for k := 4; k >= 0; k-- {
			d[k] = byte(v%85) + '!'
			v /= 85
		}
		sb.Write(d[:])
	}
	fmt.Fprintf(&sb, "\nxbtoa End N %d %x E %x S %x R %x\n", len(data), len(data), ceor&0xff, csum, crot)
	return []byte(sb.String())
}

func TestBtoaOldAndNew(t *testing.T) {
	f := New()
	want := []byte("Hello\x00\x00\x00\x00 btoa Ascii85!")
	arc := encodeBtoaOld("HELLO.TXT", want)

	r := bytes.NewReader(arc)
	sz := int64(len(arc))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "btoa" {
		t.Fatalf("Probe = %+v, want Exact btoa", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "HELLO.TXT" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["HELLO.TXT"], want) {
		t.Fatalf("got %q want %q", sink.Files["HELLO.TXT"], want)
	}

	// btoa5 with 'y' (4 spaces) and 'z' (4 zeroes) + trailing per-line checksum byte
	b5 := "xbtoa5 78 spaces.txt\nyz!\nxbtoa End N 8 8\n"
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader([]byte(b5)), int64(len(b5)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("btoa5 Extract failed: %v", err)
	}
	want2 := []byte("    \x00\x00\x00\x00")
	if !bytes.Equal(sink2.Files["spaces.txt"], want2) {
		t.Fatalf("btoa5 got %x want %x", sink2.Files["spaces.txt"], want2)
	}
}

package squash

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func packLSB9(codes []uint16) []byte {
	var out []byte
	var bitbuf uint32
	nbits := 0
	for _, c := range codes {
		bitbuf |= uint32(c&0x1ff) << uint(nbits)
		nbits += 9
		for nbits >= 8 {
			out = append(out, byte(bitbuf))
			bitbuf >>= 8
			nbits -= 8
		}
	}
	if nbits > 0 {
		out = append(out, byte(bitbuf))
	}
	return out
}

func TestSquashProbeListExtract(t *testing.T) {
	f := New()
	want := []byte("ABAB")
	// 9-bit LSB Unix-compress LZW codes for "ABAB": 'A'(65), 'B'(66), dict[257]="AB"
	lzwStream := packLSB9([]uint16{'A', 'B', 257})

	var buf bytes.Buffer
	buf.WriteString("SQSH")
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(want)))
	buf.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 0xfffff945) // RISC OS loadAddr (stamped)
	buf.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 0x54a4a118) // RISC OS execAddr
	buf.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 0) // reserved
	buf.Write(u32[:])
	buf.Write([]byte{0x1f, 0x9d, 0x8c}) // 12-bit block mode
	buf.Write(lzwStream)

	r := bytes.NewReader(buf.Bytes())
	sz := int64(buf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "LZW-12" {
		t.Fatalf("Probe = %+v, want Exact LZW-12", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{OriginalName: "sprite.sqsh"})
	if err != nil || len(ents) != 1 || ents[0].Name != "sprite" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{OriginalName: "sprite.sqsh"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["sprite"], want) {
		t.Fatalf("got %q want %q", sink.Files["sprite"], want)
	}
}

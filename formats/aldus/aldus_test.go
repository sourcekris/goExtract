package aldus

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func packMSB9(codes []uint16) []byte {
	var out []byte
	var bitbuf uint32
	nbits := 0
	for _, c := range codes {
		bitbuf = (bitbuf << 9) | uint32(c&0x1ff)
		nbits += 9
		for nbits >= 8 {
			nbits -= 8
			out = append(out, byte(bitbuf>>uint(nbits)))
		}
	}
	if nbits > 0 {
		out = append(out, byte(bitbuf<<uint(8-nbits)))
	}
	return out
}

func TestAldusLZWProbeListExtract(t *testing.T) {
	f := New()
	want := []byte("HELLO")
	// MSB-first TIFF LZW: Clear(256), 'H', 'E', 'L', 'L', 'O', EOI(257)
	segData := packMSB9([]uint16{256, 'H', 'E', 'L', 'L', 'O', 257})

	var hdr [100]byte
	copy(hdr[0:16], "ALDUS LZW   1.00")
	binary.BigEndian.PutUint16(hdr[16:18], 100) // fork1Pos
	copy(hdr[18:50], "README.TXT")
	binary.BigEndian.PutUint32(hdr[50:54], uint32(len(want)))
	binary.BigEndian.PutUint32(hdr[78:82], 100) // fork1Pos32

	var fork [22]byte
	binary.BigEndian.PutUint16(fork[0:2], 22)                  // segTabOff
	binary.BigEndian.PutUint16(fork[2:4], 4096)                // nomSegSize
	binary.BigEndian.PutUint16(fork[4:6], uint16(len(want)))   // lastSegOrig
	binary.BigEndian.PutUint32(fork[6:10], 1)                  // nsegs
	binary.BigEndian.PutUint32(fork[14:18], 124)               // dataAreaPos = 100+22+2
	binary.BigEndian.PutUint32(fork[18:22], 0)                 // nextForkPos

	var segTab [2]byte
	binary.BigEndian.PutUint16(segTab[:], uint16(len(segData)))

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(fork[:])
	buf.Write(segTab[:])
	buf.Write(segData)

	r := bytes.NewReader(buf.Bytes())
	sz := int64(buf.Len())
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "README.TXT" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["README.TXT"], want) {
		t.Fatalf("got %q want %q", sink.Files["README.TXT"], want)
	}
}

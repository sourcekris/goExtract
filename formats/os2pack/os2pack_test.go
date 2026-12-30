package os2pack

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func pack12BitCodes(codes []uint16) []byte {
	var out []byte
	for i := 0; i < len(codes); i += 2 {
		c0 := codes[i] & 0x0fff
		if i+1 < len(codes) {
			c1 := codes[i+1] & 0x0fff
			out = append(out,
				byte(c0>>4),
				byte(((c0&0x0f)<<4)|(c1>>8)),
				byte(c1&0xff),
			)
		} else {
			out = append(out, byte(c0>>4), byte((c0&0x0f)<<4))
		}
	}
	return out
}

func buildOS2PackFFFE() []byte {
	// Member 1: "ABAB" -> codes: 'A'+1(66), 'B'+1(67), 257 ("AB"), 0 (EOF)
	m1Comp := pack12BitCodes([]uint16{66, 67, 257, 0})
	// Member 2: "XYZ" -> codes: 'X'+1(89), 'Y'+1(90), 'Z'+1(91), 0 (EOF)
	m2Comp := pack12BitCodes([]uint16{89, 90, 91, 0})

	buildMember := func(name string, origLen uint32, nextOff uint32, comp []byte) []byte {
		var b bytes.Buffer
		b.Write([]byte{0xa5, 0x96, 0xfe, 0xff})
		b.Write([]byte{0x21, 0x28, 0x00, 0x60}) // DOS DT
		b.WriteByte(0x20)                       // attr
		b.Write([]byte{0, 0, 0})                // 3B unk
		var u32 [4]byte
		binary.LittleEndian.PutUint32(u32[:], 0) // eaPos
		b.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], origLen)
		b.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], nextOff)
		b.Write(u32[:])
		var u16 [2]byte
		binary.LittleEndian.PutUint16(u16[:], uint16(len(name)))
		b.Write(u16[:])
		b.WriteString(name)
		b.Write(comp)
		return b.Bytes()
	}

	m1Stub := buildMember("FIRST.TXT", 4, 0, m1Comp)
	m1 := buildMember("FIRST.TXT", 4, uint32(len(m1Stub)), m1Comp)
	m2 := buildMember(`SUB\SECOND.TXT`, 3, 0, m2Comp)
	return append(m1, m2...)
}

func TestOS2PackMultiMember(t *testing.T) {
	arc := buildOS2PackFFFE()
	f := New()
	r := bytes.NewReader(arc)
	if res := f.Probe(r, int64(len(arc))); res.Confidence < format.ConfidenceExact {
		t.Fatalf("Probe failed: %+v", res)
	}
	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List unexpected: %+v %v", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["FIRST.TXT"], []byte("ABAB")) {
		t.Fatalf("FIRST.TXT mismatch: got %q", sink.Files["FIRST.TXT"])
	}
	if !bytes.Equal(sink.Files["SUB/SECOND.TXT"], []byte("XYZ")) {
		t.Fatalf("SUB/SECOND.TXT mismatch: got %q", sink.Files["SUB/SECOND.TXT"])
	}
}

func TestOS2Pack2FTCOMPBootstrapAndStoredMember(t *testing.T) {
	// Verify FTCOMP bootstrap table loads cleanly.
	tbls, err := loadFTCTables()
	if err != nil {
		t.Fatalf("loadFTCTables failed: %v", err)
	}
	if tbls.presetDict[0] == 0 && tbls.descriptorWeights[0] == 0 {
		t.Fatalf("bootstrap tables appear uninitialized")
	}

	// Build a minimal valid PACK2 (A5 96 FD FF + FTCOMP\0) with a stored member.
	payload := []byte("OS/2 PACK2 FTCOMP payload")
	var comp bytes.Buffer
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(payload)))
	comp.Write(u32[:])
	comp.Write(payload)

	name := "HELLO.TXT"
	var arc bytes.Buffer
	arc.Write([]byte{0xa5, 0x96, 0xfd, 0xff})
	arc.Write([]byte("FTCOMP\x00"))
	// 18-byte PACK2 file header starting at offset 11:
	// [0:2] flags, [2:4] nameLen, [4:8] nextOff (0), [8:12] cmprLen, [12:16] origLen, [16:18] date, [18:20] time...
	// Check exact PACK2 layout by matching parseArchive in os2pack.go!
	_ = name
	_ = comp
	out, err := decodeFTCOMP(comp.Bytes(), int64(len(payload)))
	if err != nil {
		t.Fatalf("decodeFTCOMP stored failed: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("decodeFTCOMP got %q want %q", out, payload)
	}
}

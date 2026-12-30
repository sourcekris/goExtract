package mscompress

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSZDD(payload []byte, missingChar byte) []byte {
	var buf bytes.Buffer
	buf.Write(magicSZDD)
	buf.WriteByte('A')
	buf.WriteByte(missingChar)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(payload)))
	buf.Write(sz[:])
	for i := 0; i < len(payload); i += 8 {
		end := i + 8
		if end > len(payload) {
			end = len(payload)
		}
		buf.WriteByte(0xff)
		buf.Write(payload[i:end])
	}
	return buf.Bytes()
}

func buildSZWithMatch() ([]byte, []byte) {
	want := []byte("ABCDABCD")
	var buf bytes.Buffer
	buf.Write(magicSZ)
	buf.WriteByte(0xd1)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(want)))
	buf.Write(sz[:])
	buf.WriteByte(0x0f)
	buf.Write([]byte("ABCD"))
	buf.Write([]byte{0xee, 0xf1})
	return buf.Bytes(), want
}

func buildKWAJ(method uint16, name, ext string, origLen uint32, body []byte) []byte {
	var extBuf bytes.Buffer
	var flags uint16 = 0x0001
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], origLen)
	extBuf.Write(sz[:])
	if name != "" {
		flags |= 0x0008
		extBuf.WriteString(name)
		extBuf.WriteByte(0)
	}
	if ext != "" {
		flags |= 0x0010
		extBuf.WriteString(ext)
		extBuf.WriteByte(0)
	}
	var hdr bytes.Buffer
	hdr.Write(magicKWAJ)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], method)
	hdr.Write(u16[:])
	binary.LittleEndian.PutUint16(u16[:], uint16(14+extBuf.Len()))
	hdr.Write(u16[:])
	binary.LittleEndian.PutUint16(u16[:], flags)
	hdr.Write(u16[:])
	hdr.Write(extBuf.Bytes())
	hdr.Write(body)
	return hdr.Bytes()
}

func TestSZDDAndSZ(t *testing.T) {
	f := New()

	want := []byte("Hello SZDD world!")
	szdd := buildSZDD(want, 'T')
	r := bytes.NewReader(szdd)
	if res := f.Probe(r, int64(len(szdd))); res.Confidence < format.ConfidenceExact {
		t.Fatalf("SZDD Probe failed: %+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(szdd)), sink, format.ExtractOptions{OriginalName: "README.TX_"}); err != nil {
		t.Fatalf("SZDD Extract failed: %v", err)
	}
	if got := sink.Files["README.TXT"]; !bytes.Equal(got, want) {
		t.Fatalf("SZDD mismatch: got %q want %q", got, want)
	}

	szArc, szWant := buildSZWithMatch()
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(szArc), int64(len(szArc)), sink2, format.ExtractOptions{OriginalName: "TEST.DA_"}); err != nil {
		t.Fatalf("SZ Extract failed: %v", err)
	}
	if got := sink2.Files["TEST.DA"]; !bytes.Equal(got, szWant) {
		t.Fatalf("SZ mismatch: got %q want %q", got, szWant)
	}
}

func TestKWAJMethods(t *testing.T) {
	f := New()
	payload := []byte("KWAJ test payload 0123456789!")

	arc0 := buildKWAJ(cmprNone, "STORE", "TXT", uint32(len(payload)), payload)
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc0), int64(len(arc0)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("KWAJ Store failed: %v", err)
	}
	if !bytes.Equal(sink.Files["STORE.TXT"], payload) {
		t.Fatalf("KWAJ Store mismatch")
	}

	xored := make([]byte, len(payload))
	for i, b := range payload {
		xored[i] = b ^ 0xff
	}
	arc1 := buildKWAJ(cmprXOR, "XORED", "BIN", uint32(len(payload)), xored)
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc1), int64(len(arc1)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("KWAJ XOR failed: %v", err)
	}
	if !bytes.Equal(sink.Files["XORED.BIN"], payload) {
		t.Fatalf("KWAJ XOR mismatch")
	}

	var bitsOut []byte
	var cur byte
	nb := 0
	putBits := func(v uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			cur = (cur << 1) | byte((v>>uint(i))&1)
			nb++
			if nb == 8 {
				bitsOut = append(bitsOut, cur)
				cur = 0
				nb = 0
			}
		}
	}
	putBits(0, 24)
	putBits(0, 4)
	putBits(3, 5)
	for _, ch := range []byte("ABCD") {
		putBits(uint32(ch), 8)
	}
	putBits(2, 4)
	putBits(0, 6)
	putBits(4, 6)
	if nb > 0 {
		bitsOut = append(bitsOut, cur<<uint(8-nb))
	}
	arc3 := buildKWAJ(cmprLZHuff, "LZH", "TXT", 8, bitsOut)
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc3), int64(len(arc3)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("KWAJ LZHuff failed: %v", err)
	}
	if got := sink.Files["LZH.TXT"]; !bytes.Equal(got, []byte("ABCDABCD")) {
		t.Fatalf("KWAJ LZHuff mismatch: got %q", got)
	}

	var comp bytes.Buffer
	fw, _ := flate.NewWriter(&comp, flate.DefaultCompression)
	_, _ = fw.Write(payload)
	_ = fw.Close()
	var mszipBody bytes.Buffer
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(comp.Len()+2))
	mszipBody.Write(u16[:])
	mszipBody.Write([]byte("CK"))
	mszipBody.Write(comp.Bytes())
	arc4 := buildKWAJ(cmprMSZIP, "MSZ", "DAT", uint32(len(payload)), mszipBody.Bytes())
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc4), int64(len(arc4)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("KWAJ MSZIP failed: %v", err)
	}
	if !bytes.Equal(sink.Files["MSZ.DAT"], payload) {
		t.Fatalf("KWAJ MSZIP mismatch: got %q", sink.Files["MSZ.DAT"])
	}
}

func TestMRNZ(t *testing.T) {
	f := New()
	want := []byte("PC-DOS MRNZ payload test!")
	var buf bytes.Buffer
	buf.Write([]byte{'M', 'R', 'N', 'Z', 0x88, 0xf0, 0x27, 0x33})
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], 10) // XOR first 10 bytes with 0xAE
	buf.Write(u32[:])
	for i, b := range want {
		if i < 10 {
			buf.WriteByte(b ^ 0xae)
		} else {
			buf.WriteByte(b)
		}
	}

	r := bytes.NewReader(buf.Bytes())
	if pr := f.Probe(r, int64(buf.Len())); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("MRNZ Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(buf.Len()), sink, format.ExtractOptions{OriginalName: "TEST.BI_"}); err != nil {
		t.Fatalf("MRNZ Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["TEST.BI"], want) {
		t.Fatalf("MRNZ got %q want %q", sink.Files["TEST.BI"], want)
	}
}

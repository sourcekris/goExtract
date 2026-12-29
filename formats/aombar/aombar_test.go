package aombar

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"testing"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], c)
	}
	return b
}

func buildTestAomBar(t *testing.T) ([]byte, map[string][]byte) {
	t.Helper()
	plain := []byte("Hello Age of Mythology BAR!\n")
	nested := []byte("Nested zlib-compressed l33t member in AoM BAR!\n")

	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(nested); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var l33t bytes.Buffer
	l33t.WriteString("l33t")
	_ = binary.Write(&l33t, binary.LittleEndian, uint32(len(nested)))
	l33t.Write(zbuf.Bytes())

	type rec struct {
		path   string
		uncomp []byte
		stored []byte
		comp   bool
		off    int64
	}
	recs := []rec{
		{path: "hello.txt", uncomp: plain, stored: plain, comp: false},
		{path: `sub\deep.txt`, uncomp: nested, stored: l33t.Bytes(), comp: true},
	}

	var out bytes.Buffer
	out.Write(make([]byte, v6HeaderSize)) // placeholder header

	for i := range recs {
		recs[i].off = int64(out.Len())
		out.Write(recs[i].stored)
	}
	tableOff := int64(out.Len())

	rootPath := encodeUTF16LE(`data\`)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rootPath)/2))
	out.Write(rootPath)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(recs)))

	for _, r := range recs {
		p := encodeUTF16LE(r.path)
		_ = binary.Write(&out, binary.LittleEndian, r.off)
		_ = binary.Write(&out, binary.LittleEndian, int32(len(r.uncomp)))
		_ = binary.Write(&out, binary.LittleEndian, int32(len(r.stored)))
		_ = binary.Write(&out, binary.LittleEndian, int32(len(r.stored)))
		_ = binary.Write(&out, binary.LittleEndian, int32(len(p)/2))
		out.Write(p)
		if r.comp {
			_ = binary.Write(&out, binary.LittleEndian, uint32(1))
		} else {
			_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		}
	}

	buf := out.Bytes()
	copy(buf[0:4], barMagic)
	binary.LittleEndian.PutUint32(buf[4:8], 6)
	binary.LittleEndian.PutUint32(buf[8:12], barID1)
	binary.LittleEndian.PutUint32(buf[280:284], uint32(len(recs)))
	binary.LittleEndian.PutUint32(buf[284:288], 0)
	binary.LittleEndian.PutUint64(buf[288:296], uint64(tableOff))

	return buf, map[string][]byte{
		"hello.txt":    plain,
		"sub/deep.txt": nested,
	}
}

func TestAomBarRoundTrip(t *testing.T) {
	raw, want := buildTestAomBar(t)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	for k, v := range want {
		if !bytes.Equal(sink.files[k], v) {
			t.Errorf("file %s = %q, want %q", k, sink.files[k], v)
		}
	}
}

func TestAomBarRejectGarbage(t *testing.T) {
	f := &Format{}
	if pr := f.Probe(bytes.NewReader([]byte("ESPNgarbage")), 11); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("unexpected match: %+v", pr)
	}
}

func TestAomBarV2RoundTrip(t *testing.T) {
	plain := []byte("Classic AoE3 BAR v2 payload!\n")
	var out bytes.Buffer
	out.Write(make([]byte, v2HeaderSize))
	dataOff := uint32(out.Len())
	out.Write(plain)
	tableOff := uint32(out.Len())

	root := encodeUTF16LE(`Fonts\`)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(root)/2))
	out.Write(root)
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))

	p := encodeUTF16LE("framd.ttf")
	_ = binary.Write(&out, binary.LittleEndian, dataOff)
	_ = binary.Write(&out, binary.LittleEndian, int32(len(plain)))
	_ = binary.Write(&out, binary.LittleEndian, int32(len(plain)))
	var sysTime [16]byte
	binary.LittleEndian.PutUint16(sysTime[0:2], 2005)
	binary.LittleEndian.PutUint16(sysTime[2:4], 10)
	binary.LittleEndian.PutUint16(sysTime[6:8], 18)
	out.Write(sysTime[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(p)/2))
	out.Write(p)

	raw := out.Bytes()
	copy(raw[0:4], barMagic)
	binary.LittleEndian.PutUint32(raw[4:8], 2)
	binary.LittleEndian.PutUint32(raw[8:12], barID1)
	binary.LittleEndian.PutUint32(raw[280:284], 1)
	binary.LittleEndian.PutUint32(raw[284:288], tableOff)

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "BAR v2" {
		t.Fatalf("v2 Probe = %+v, want Exact/BAR v2", pr)
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("v2 Extract: %v", err)
	}
	if !bytes.Equal(sink.files["framd.ttf"], plain) {
		t.Fatalf("framd.ttf = %q, want %q", sink.files["framd.ttf"], plain)
	}
}

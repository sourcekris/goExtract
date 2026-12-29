package bga

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

const fixtureBZ2B64 = "QlpoOTFBWSZTWZUzeJIAAATdgAAQYAAQADDANiTAMCAAMU0yMTExCgaYnqZHqXlEHXZ3ZMgGfG1Cqn4u5IpwoSEqZvEk"

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func appendBGAMember(buf *bytes.Buffer, method, dirName, fileName string, origSize uint32, comp []byte) {
	var body bytes.Buffer
	body.WriteString(method)
	_ = binary.Write(&body, binary.LittleEndian, uint32(len(comp)))
	_ = binary.Write(&body, binary.LittleEndian, origSize)
	_ = binary.Write(&body, binary.LittleEndian, uint16(0x5821)) // DOS date 2024-01-01
	_ = binary.Write(&body, binary.LittleEndian, uint16(0x0000)) // DOS time
	body.WriteByte(0x20)                                         // archive attrib
	body.WriteByte(0)                                            // headerType
	_ = binary.Write(&body, binary.LittleEndian, uint16(0))      // arcType
	_ = binary.Write(&body, binary.LittleEndian, uint16(len(dirName)))
	_ = binary.Write(&body, binary.LittleEndian, uint16(len(fileName)))
	body.WriteString(dirName)
	body.WriteString(fileName)

	var sum uint32
	for _, b := range body.Bytes() {
		sum += uint32(b)
	}
	_ = binary.Write(buf, binary.LittleEndian, sum)
	buf.Write(body.Bytes())
	buf.Write(comp)
}

func TestBGARoundTrip(t *testing.T) {
	gzPlain := []byte("Hello BGA GZIP member!\n")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(gzPlain); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	bzComp, err := base64.StdEncoding.DecodeString(fixtureBZ2B64)
	if err != nil {
		t.Fatal(err)
	}
	bzPlain := []byte("Hello BGA bzip2 payload!\n")

	var arc bytes.Buffer
	appendBGAMember(&arc, methodGZIP, "", "hello.txt", uint32(len(gzPlain)), gzBuf.Bytes())
	appendBGAMember(&arc, methodBZ2, `sub\`, "deep.txt", uint32(len(bzPlain)), bzComp)
	raw := arc.Bytes()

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
	if !bytes.Equal(sink.files["hello.txt"], gzPlain) {
		t.Errorf("hello.txt = %q", sink.files["hello.txt"])
	}
	if !bytes.Equal(sink.files["sub/deep.txt"], bzPlain) {
		t.Errorf("sub/deep.txt = %q", sink.files["sub/deep.txt"])
	}
}

func TestBGACorruptChecksum(t *testing.T) {
	var arc bytes.Buffer
	appendBGAMember(&arc, methodGZIP, "", "a.txt", 0, nil)
	raw := arc.Bytes()
	raw[0] ^= 1
	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected reject on bad checksum, got %+v", pr)
	}
}

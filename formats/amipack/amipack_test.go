package amipack

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestAmiPack() []byte {
	var buf bytes.Buffer
	var head [headSize]byte
	copy(head[0:4], magic)
	buf.Write(head[:])

	// Directory "sub"
	var dHdr [entryHeadSize]byte
	dHdr[0] = entryNewDir
	dHdr[1] = 3
	buf.Write(dHdr[:])
	buf.WriteString("sub")

	// Stored file "hello.txt" inside "sub/"
	payload := []byte("Hello from AmiPack!")
	var fHdr [entryHeadSize]byte
	fHdr[0] = entryFile
	fHdr[1] = 9
	buf.Write(fHdr[:])
	buf.WriteString("hello.txt")
	var fl [fileHeadSize]byte
	binary.BigEndian.PutUint32(fl[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(fl[4:8], uint32(len(payload)))
	fl[8] = 0 // Stored
	buf.Write(fl[:])
	buf.Write(payload)

	// Leave directory
	var lHdr [entryHeadSize]byte
	lHdr[0] = entryLeaveDir
	buf.Write(lHdr[:])

	// Root stored file "root.bin"
	rootPayload := []byte{1, 2, 3, 4, 5}
	fHdr[0] = entryFile
	fHdr[1] = 8
	buf.Write(fHdr[:])
	buf.WriteString("root.bin")
	binary.BigEndian.PutUint32(fl[0:4], uint32(len(rootPayload)))
	binary.BigEndian.PutUint32(fl[4:8], uint32(len(rootPayload)))
	fl[8] = 0
	buf.Write(fl[:])
	buf.Write(rootPayload)

	return buf.Bytes()
}

func TestAmiPackProbeListExtract(t *testing.T) {
	data := buildTestAmiPack()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%+v, %v), want 3 entries", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["sub/hello.txt"]) != "Hello from AmiPack!" {
		t.Fatalf("sub/hello.txt = %q", sink.Files["sub/hello.txt"])
	}
	if !bytes.Equal(sink.Files["root.bin"], []byte{1, 2, 3, 4, 5}) {
		t.Fatalf("root.bin = %x", sink.Files["root.bin"])
	}

	// Reject bad magic.
	if p := f.Probe(bytes.NewReader([]byte("NOPE12345678901234567890123456")), 30); p.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on invalid magic, got %+v", p)
	}
}

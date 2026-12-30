package cfl3

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func zlibCompress(t *testing.T, data []byte, stripAdler bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if stripAdler {
		b = b[:len(b)-4]
	}
	return b
}

func TestCFL3StoreAndZlib(t *testing.T) {
	f := New()
	p1 := []byte("uncompressed CFL3 member")
	p2 := []byte("compressed CFL3 member without adler32 trailer, repeated repeated repeated!")
	z2 := zlibCompress(t, p2, true) // emulate Fathammer CFL3 Adler-32-omitted chunk

	var body bytes.Buffer
	// Reserve 12-byte header
	body.Write(make([]byte, 12))

	// Entry 1 (Store)
	off1 := uint32(body.Len())
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(p1)))
	body.Write(u32[:])
	body.Write(p1)

	// Entry 2 (Zlib, no Adler-32)
	off2 := uint32(body.Len())
	binary.LittleEndian.PutUint32(u32[:], uint32(4+len(z2)))
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(len(p2)))
	body.Write(u32[:])
	body.Write(z2)

	// Build directory
	var dir bytes.Buffer
	addDir := func(name string, orig, off, flags uint32) {
		binary.LittleEndian.PutUint32(u32[:], orig)
		dir.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], off)
		dir.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], flags)
		dir.Write(u32[:])
		var u16 [2]byte
		binary.LittleEndian.PutUint16(u16[:], uint16(len(name)))
		dir.Write(u16[:])
		dir.WriteString(name)
	}
	addDir("a.txt", uint32(len(p1)), off1, 0)
	addDir("sub/b.txt", uint32(len(p2)), off2, 1)

	dirOff := uint32(body.Len())
	zDir := zlibCompress(t, dir.Bytes(), true)
	binary.LittleEndian.PutUint32(u32[:], 1) // flags=1 (zlib)
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(4+len(zDir)))
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(dir.Len()))
	body.Write(u32[:])
	body.Write(zDir)

	// Footer: totalSize(4) + "3CFL"
	totalSize := uint32(body.Len() + 8)
	binary.LittleEndian.PutUint32(u32[:], totalSize)
	body.Write(u32[:])
	body.WriteString("3CFL")

	raw := body.Bytes()
	copy(raw[0:4], "CFL3")
	binary.LittleEndian.PutUint32(raw[4:8], dirOff)
	binary.LittleEndian.PutUint32(raw[8:12], uint32(dir.Len()))

	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 2 {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["a.txt"], p1) || !bytes.Equal(sink.Files["sub/b.txt"], p2) {
		t.Fatalf("mismatch: %+v", sink.Files)
	}
}

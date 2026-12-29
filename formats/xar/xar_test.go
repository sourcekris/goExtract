package xar

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

const fixtureBZ2B64 = "QlpoOTFBWSZTWZUzeJIAAATdgAAQYAAQADDANiTAMCAAMU0yMTExCgaYnqZHqXlEHXZ3ZMgGfG1Cqn4u5IpwoSEqZvEk"

type memSink struct {
	files map[string][]byte
	dirs  map[string]bool
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		m.dirs[e.Name] = true
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func zlibCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha1Hex(b []byte) string {
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:])
}

func buildTestXAR(t *testing.T) []byte {
	t.Helper()
	plain := []byte("Hello XAR Store!\n")
	zData := []byte("Hello XAR Zlib member in nested directory!\n")
	zComp := zlibCompress(t, zData)
	bzData := []byte("Hello BGA bzip2 payload!\n")
	bzComp, err := base64.StdEncoding.DecodeString(fixtureBZ2B64)
	if err != nil {
		t.Fatal(err)
	}

	var heap bytes.Buffer
	offPlain := heap.Len()
	heap.Write(plain)
	offZ := heap.Len()
	heap.Write(zComp)
	offBZ := heap.Len()
	heap.Write(bzComp)

	tocXML := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<xar><toc>
  <file id="1">
    <name>hello.txt</name>
    <type>file</type>
    <mtime>2025-01-02T03:04:05Z</mtime>
    <data>
      <length>%d</length>
      <offset>%d</offset>
      <size>%d</size>
      <encoding style="application/octet-stream"/>
      <extracted-checksum style="sha1">%s</extracted-checksum>
    </data>
  </file>
  <file id="2">
    <name>sub</name>
    <type>directory</type>
    <file id="3">
      <name>zlib.txt</name>
      <type>file</type>
      <data>
        <length>%d</length>
        <offset>%d</offset>
        <size>%d</size>
        <encoding style="application/x-gzip"/>
        <extracted-checksum style="sha1">%s</extracted-checksum>
      </data>
    </file>
    <file id="4">
      <name>bz2.txt</name>
      <type>file</type>
      <data>
        <length>%d</length>
        <offset>%d</offset>
        <size>%d</size>
        <encoding style="application/x-bzip2"/>
        <extracted-checksum style="sha1">%s</extracted-checksum>
      </data>
    </file>
    <file id="5">
      <name>evil_link</name>
      <type>symlink</type>
      <link type="broken">/etc/passwd</link>
    </file>
  </file>
</toc></xar>`,
		len(plain), offPlain, len(plain), sha1Hex(plain),
		len(zComp), offZ, len(zData), sha1Hex(zData),
		len(bzComp), offBZ, len(bzData), sha1Hex(bzData),
	)
	tocComp := zlibCompress(t, []byte(tocXML))

	var out bytes.Buffer
	out.WriteString("xar!")
	_ = binary.Write(&out, binary.BigEndian, uint16(28))
	_ = binary.Write(&out, binary.BigEndian, uint16(1))
	_ = binary.Write(&out, binary.BigEndian, uint64(len(tocComp)))
	_ = binary.Write(&out, binary.BigEndian, uint64(len(tocXML)))
	_ = binary.Write(&out, binary.BigEndian, uint32(1)) // SHA-1
	out.Write(tocComp)
	out.Write(heap.Bytes())
	return out.Bytes()
}

func TestXARRoundTrip(t *testing.T) {
	raw := buildTestXAR(t)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	// 1 dir + 3 regular files (symlink skipped)
	if len(entries) != 4 {
		t.Fatalf("List len = %d, want 4", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}, dirs: map[string]bool{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["hello.txt"]) != "Hello XAR Store!\n" {
		t.Errorf("hello.txt = %q", sink.files["hello.txt"])
	}
	if string(sink.files["sub/zlib.txt"]) != "Hello XAR Zlib member in nested directory!\n" {
		t.Errorf("sub/zlib.txt = %q", sink.files["sub/zlib.txt"])
	}
	if string(sink.files["sub/bz2.txt"]) != "Hello BGA bzip2 payload!\n" {
		t.Errorf("sub/bz2.txt = %q", sink.files["sub/bz2.txt"])
	}
	if _, leaked := sink.files["sub/evil_link"]; leaked {
		t.Errorf("symlink should have been skipped")
	}
}

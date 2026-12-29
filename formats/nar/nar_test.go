package nar

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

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

func narStr(buf *bytes.Buffer, s string) {
	_ = binary.Write(buf, binary.LittleEndian, uint64(len(s)))
	buf.WriteString(s)
	if pad := pad8(int64(len(s))); pad > 0 {
		buf.Write(make([]byte, pad))
	}
}

func buildTestNAR() []byte {
	var b bytes.Buffer
	narStr(&b, "nix-archive-1")
	narStr(&b, "(")
	narStr(&b, "type")
	narStr(&b, "directory")

	// Entry 1: hello.txt (regular)
	narStr(&b, "entry")
	narStr(&b, "(")
	narStr(&b, "name")
	narStr(&b, "hello.txt")
	narStr(&b, "node")
	narStr(&b, "(")
	narStr(&b, "type")
	narStr(&b, "regular")
	narStr(&b, "contents")
	narStr(&b, "Hello Nix Archive!\n")
	narStr(&b, ")")
	narStr(&b, ")")

	// Entry 2: link (symlink - must be skipped)
	narStr(&b, "entry")
	narStr(&b, "(")
	narStr(&b, "name")
	narStr(&b, "link")
	narStr(&b, "node")
	narStr(&b, "(")
	narStr(&b, "type")
	narStr(&b, "symlink")
	narStr(&b, "target")
	narStr(&b, "/etc/passwd")
	narStr(&b, ")")
	narStr(&b, ")")

	// Entry 3: sub/run.sh (executable regular)
	narStr(&b, "entry")
	narStr(&b, "(")
	narStr(&b, "name")
	narStr(&b, "sub")
	narStr(&b, "node")
	narStr(&b, "(")
	narStr(&b, "type")
	narStr(&b, "directory")
	narStr(&b, "entry")
	narStr(&b, "(")
	narStr(&b, "name")
	narStr(&b, "run.sh")
	narStr(&b, "node")
	narStr(&b, "(")
	narStr(&b, "type")
	narStr(&b, "regular")
	narStr(&b, "executable")
	narStr(&b, "")
	narStr(&b, "contents")
	narStr(&b, "#!/bin/sh\necho hi\n")
	narStr(&b, ")")
	narStr(&b, ")")
	narStr(&b, ")")
	narStr(&b, ")")

	narStr(&b, ")")
	return b.Bytes()
}

func TestNARRoundTrip(t *testing.T) {
	raw := buildTestNAR()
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
		t.Fatalf("List len = %d, want 2 (symlink skipped)", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}, dirs: map[string]bool{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["hello.txt"]) != "Hello Nix Archive!\n" {
		t.Errorf("hello.txt = %q", sink.files["hello.txt"])
	}
	if string(sink.files["sub/run.sh"]) != "#!/bin/sh\necho hi\n" {
		t.Errorf("sub/run.sh = %q", sink.files["sub/run.sh"])
	}
	if _, leaked := sink.files["link"]; leaked {
		t.Errorf("symlink must not be extracted")
	}
}

func TestNARSingleFileRoot(t *testing.T) {
	var b bytes.Buffer
	narStr(&b, "nix-archive-1")
	narStr(&b, "(")
	narStr(&b, "type")
	narStr(&b, "regular")
	narStr(&b, "contents")
	narStr(&b, "single file payload")
	narStr(&b, ")")
	raw := b.Bytes()

	f := &Format{}
	sink := &memSink{files: map[string][]byte{}, dirs: map[string]bool{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{OriginalName: "foo.txt.nar"}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["foo.txt"]) != "single file payload" {
		t.Fatalf("got %q", sink.files["foo.txt"])
	}
}

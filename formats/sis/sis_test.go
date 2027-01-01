package sis

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if m.files == nil {
		m.files = make(map[string][]byte)
	}
	m.files[e.Name] = data
	return nil
}

func buildSyntheticSIS(name string, payload []byte, useZlib bool) []byte {
	var data []byte
	if useZlib {
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		zw.Write(payload)
		zw.Close()
		data = zbuf.Bytes()
	} else {
		data = payload
	}

	hdrSize := 72
	langsPtr := hdrSize
	langBytes := []byte{0x01, 0x00} // EN
	namePos := langsPtr + len(langBytes)
	nameBytes := []byte(name)
	dataPos := namePos + len(nameBytes)
	filesPtr := dataPos + len(data)

	var hdr [72]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x10001234)
	if useZlib {
		binary.LittleEndian.PutUint32(hdr[4:8], uid2EPOC6)
	} else {
		binary.LittleEndian.PutUint32(hdr[4:8], uid2EPOC345)
	}
	binary.LittleEndian.PutUint32(hdr[8:12], uid3SIS)
	var even, odd [6]byte
	for k := 0; k < 6; k++ {
		even[k] = hdr[2*k]
		odd[k] = hdr[2*k+1]
	}
	uid4 := (uint32(crc16.ChecksumXMODEM(odd[:])) << 16) | uint32(crc16.ChecksumXMODEM(even[:]))
	binary.LittleEndian.PutUint32(hdr[12:16], uid4)
	binary.LittleEndian.PutUint16(hdr[18:20], 1) // nlangs
	binary.LittleEndian.PutUint16(hdr[20:22], 1) // nfiles
	binary.LittleEndian.PutUint32(hdr[48:52], uint32(langsPtr))
	binary.LittleEndian.PutUint32(hdr[52:56], uint32(filesPtr))

	var buf bytes.Buffer
	buf.Write(hdr[:])
	buf.Write(langBytes)
	buf.Write(nameBytes)
	buf.Write(data)

	// File record
	writeU32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		buf.Write(b[:])
	}
	writeU32(0) // rectype = simple file
	writeU32(0) // filetype = standard file
	writeU32(0) // file details
	writeU32(uint32(len(nameBytes)))
	writeU32(uint32(namePos))
	writeU32(uint32(len(nameBytes)))
	writeU32(uint32(namePos))
	writeU32(uint32(len(data)))
	writeU32(uint32(dataPos))
	if useZlib {
		writeU32(uint32(len(payload)))
		writeU32(0) // mime len
		writeU32(0) // mime ptr
	}
	return buf.Bytes()
}

func TestSyntheticSIS(t *testing.T) {
	want := []byte("Hello Symbian EPOC SIS world! Repeating repeating repeating...")
	for _, z := range []bool{false, true} {
		arch := buildSyntheticSIS(`!:\system\apps\hello\hello.txt`, want, z)
		f := New()
		pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
		if pr.Confidence != format.ConfidenceExact {
			t.Fatalf("zlib=%v: Probe confidence = %v", z, pr.Confidence)
		}
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("zlib=%v: Extract failed: %v", z, err)
		}
		got, ok := sink.files["system/apps/hello/hello.txt"]
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("zlib=%v: mismatch, keys=%v", z, sink.files)
		}
	}
}

func TestSembianceSIS(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "epocInstallationPackage")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance epocInstallationPackage corpus not present: %v", err)
	}
	f := New()
	tested := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		pr := f.Probe(bytes.NewReader(data), int64(len(data)))
		if pr.Confidence != format.ConfidenceExact {
			t.Errorf("%s: Probe confidence = %v", de.Name(), pr.Confidence)
			continue
		}
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		if len(sink.files) == 0 {
			t.Errorf("%s: extracted 0 files", de.Name())
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no SIS samples tested")
	}
	t.Logf("extracted %d/%d epocInstallationPackage samples", tested, len(entries))
}

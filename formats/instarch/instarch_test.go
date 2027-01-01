package instarch

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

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

func encodeDCLLiterals(payload []byte) []byte {
	var bits []byte
	emit := func(val uint32, n int) {
		for i := 0; i < n; i++ {
			bits = append(bits, byte((val>>uint(i))&1))
		}
	}
	for _, b := range payload {
		emit(0, 1)
		emit(uint32(b), 8)
	}
	emit(1, 1)
	emit(0x00, 7)
	emit(0xFF, 8)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	out := []byte{0x00, 0x06}
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b |= bits[i+j] << uint(j)
		}
		out = append(out, b)
	}
	return out
}

func buildSyntheticInstArch(name string, payload []byte) []byte {
	comp := encodeDCLLiterals(payload)
	var buf bytes.Buffer
	var hdr [82]byte
	copy(hdr[0:6], magic)
	binary.LittleEndian.PutUint16(hdr[78:80], 1)
	buf.Write(hdr[:])

	// Member header size: 22 + len(name) + 2 + len(name)
	dataOff := uint32(82 + 22 + len(name) + 2 + len(name))
	var mhdr [22]byte
	binary.LittleEndian.PutUint32(mhdr[0:4], dataOff)
	binary.LittleEndian.PutUint32(mhdr[4:8], uint32(len(comp)))
	binary.LittleEndian.PutUint32(mhdr[8:12], uint32(len(payload)))
	binary.LittleEndian.PutUint16(mhdr[20:22], uint16(len(name)))
	buf.Write(mhdr[:])
	buf.WriteString(name)
	var n2 [2]byte
	binary.LittleEndian.PutUint16(n2[:], uint16(len(name)))
	buf.Write(n2[:])
	buf.WriteString(name)
	buf.Write(comp)
	return buf.Bytes()
}

func TestSyntheticInstArch(t *testing.T) {
	want := []byte("InstallShield installer payload!")
	arch := buildSyntheticInstArch("setup.dll", want)
	f := New()

	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want ConfidenceExact", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["setup.dll"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["setup.dll"], want)
	}
}

func TestSembianceInstArch(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "installShieldInstallerArchive")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance installShieldInstallerArchive corpus not present: %v", err)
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
		t.Fatal("no instarch samples tested")
	}
	t.Logf("extracted %d/%d installShieldInstallerArchive samples", tested, len(entries))
}

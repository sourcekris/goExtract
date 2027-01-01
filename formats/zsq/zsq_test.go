package zsq

import (
	"bytes"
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

// buildSyntheticZSQ encodes a short byte slice with no repeated pairs using
// root 12-bit mid-square hashed LZW codes.
func buildSyntheticZSQ(name string, payload []byte) []byte {
	var tab [tabSize]hashEntry
	insert := func(pred uint16, foll byte) uint16 {
		idx := midSquareHash(pred, foll)
		if !tab[idx].used {
			tab[idx] = hashEntry{used: true, parent: pred, value: foll}
			return idx
		}
		for tab[idx].next != 0 {
			idx = tab[idx].next
		}
		p := (idx + 101) & 0x0FFF
		for tab[p].used {
			p = (p + 1) & 0x0FFF
		}
		tab[idx].next = p
		tab[p] = hashEntry{used: true, parent: pred, value: foll}
		return p
	}
	var rootCode [256]uint16
	for i := 0; i < 256; i++ {
		rootCode[i] = insert(noPred, byte(i))
	}

	var codes []uint16
	for _, b := range payload {
		codes = append(codes, rootCode[b])
	}
	var comp bytes.Buffer
	for i := 0; i < len(codes); i += 2 {
		c0 := codes[i]
		if i+1 < len(codes) {
			c1 := codes[i+1]
			comp.WriteByte(byte(c0 >> 4))
			comp.WriteByte(byte((c0<<4)&0xF0) | byte(c1>>8))
			comp.WriteByte(byte(c1))
		} else {
			comp.WriteByte(byte(c0 >> 4))
			comp.WriteByte(byte((c0 << 4) & 0xF0))
		}
	}

	var buf bytes.Buffer
	buf.WriteString("WACK")
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], crc16.Sum16(payload))
	buf.Write(u16[:])
	hdrLen := uint16(4 + len(name) + 1)
	binary.LittleEndian.PutUint16(u16[:], hdrLen)
	buf.Write(u16[:])
	buf.Write([]byte{0x51, 0x57, 0xA5, 0xA0})
	buf.WriteString(name)
	buf.WriteByte(0)
	buf.Write(comp.Bytes())
	return buf.Bytes()
}

func TestSyntheticZSQ(t *testing.T) {
	want := []byte("ABCDEF123456")
	arch := buildSyntheticZSQ("TEST.TXT", want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["TEST.TXT"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["TEST.TXT"], want)
	}
}

func TestSembianceZSQ(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "zsq")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance zsq corpus not present: %v", err)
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
		for name, out := range sink.files {
			t.Logf("%s -> %s (%d bytes): %q", de.Name(), name, len(out), string(out))
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no zsq samples tested")
	}
}

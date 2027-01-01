package atr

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

func buildSyntheticATR(payload []byte) []byte {
	// Standard 720-sector 128-byte single-density ATR = 16 + 92160 bytes.
	const imgSize = 720 * 128
	buf := make([]byte, 16+imgSize)
	buf[0], buf[1] = 0x96, 0x02
	binary.LittleEndian.PutUint16(buf[2:4], imgSize/16)
	binary.LittleEndian.PutUint16(buf[4:6], 128)

	// Directory sector 361 entry 0
	dirPos, _ := sectorPosAndSize(361, 128)
	rec := buf[dirPos : dirPos+16]
	rec[0] = 0x42 // in use
	binary.LittleEndian.PutUint16(rec[1:3], 1) // 1 sector
	binary.LittleEndian.PutUint16(rec[3:5], 4) // start sector 4
	copy(rec[5:13], "HELLO   ")
	copy(rec[13:16], "TXT")

	// Sector 4 data
	datPos, _ := sectorPosAndSize(4, 128)
	copy(buf[datPos:], payload)
	buf[datPos+125] = 0 // next hi
	buf[datPos+126] = 0 // next lo (EOF)
	buf[datPos+127] = byte(len(payload))
	return buf
}

func TestSyntheticATR(t *testing.T) {
	want := []byte("Hello Atari 800 DOS!")
	arch := buildSyntheticATR(want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["HELLO.TXT"], want) {
		t.Fatalf("mismatch: got %v", sink.files)
	}
}

func TestSembianceATR(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "atr")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance atr corpus not present: %v", err)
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
		tested++
	}
	if tested == 0 {
		t.Fatal("no atr samples tested")
	}
	t.Logf("extracted %d/%d atr samples", tested, len(entries))
}

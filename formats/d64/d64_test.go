package d64

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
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

func buildSyntheticD64(payload []byte) []byte {
	img := make([]byte, size35Track)
	// BAM at Track 18 Sector 0 (offset 357*256)
	bam := img[bamSectorOffset : bamSectorOffset+256]
	bam[0], bam[1], bam[2], bam[3] = 18, 1, 0x41, 0x00
	bam[0xA0], bam[0xA1], bam[0xA4] = 0xA0, 0xA0, 0xA0
	bam[0xA5], bam[0xA6] = '2', 'A'

	// Dir sector at Track 18 Sector 1 (offset 358*256)
	dirOff, _ := sectorOffset(18, 1, 35)
	dir := img[dirOff : dirOff+256]
	dir[0], dir[1] = 0, 0xFF
	dir[2] = 0x80 | ftypePRG
	dir[3], dir[4] = 1, 0 // Track 1 Sector 0
	for i := 5; i < 21; i++ {
		dir[i] = 0xA0
	}
	copy(dir[5:], "HELLO")
	binary.LittleEndian.PutUint16(dir[30:32], 1)

	// Data at Track 1 Sector 0 (offset 0)
	img[0] = 0
	img[1] = byte(len(payload) + 1)
	copy(img[2:], payload)
	return img
}

func TestSyntheticD64(t *testing.T) {
	want := []byte("Hello Commodore 1541!")
	img := buildSyntheticD64(want)
	f := New()
	pr := f.Probe(bytes.NewReader(img), int64(len(img)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(img), int64(len(img)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["HELLO.prg"], want) {
		t.Fatalf("mismatch: got %v", sink.files)
	}
}

func TestSembianceD64(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "commodoreDiskImage")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance commodoreDiskImage not present: %v", err)
	}
	f := New()
	d64Count, probed, extracted := 0, 0, 0
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(strings.ToLower(de.Name()), ".d64") {
			continue
		}
		d64Count++
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		pr := f.Probe(bytes.NewReader(data), int64(len(data)))
		if pr.Confidence != format.ConfidenceExact {
			t.Errorf("%s: Probe confidence = %v", de.Name(), pr.Confidence)
			continue
		}
		probed++
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		extracted++
	}
	t.Logf("commodoreDiskImage .d64: probed=%d/%d extracted=%d/%d", probed, d64Count, extracted, d64Count)
	if d64Count > 0 && extracted == 0 {
		t.Fatal("no D64 samples extracted")
	}
}

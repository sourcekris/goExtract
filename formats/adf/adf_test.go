package adf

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

func buildSyntheticADF(payload []byte) []byte {
	img := make([]byte, adfSizeDD)
	// Bootblock: "DOS\x01" (FFS)
	copy(img[0:4], []byte{'D', 'O', 'S', 0x01})
	binary.BigEndian.PutUint32(img[8:12], 880)

	// Root block at 880
	rb := img[880*blockSize : 881*blockSize]
	binary.BigEndian.PutUint32(rb[0:4], tHeader)
	binary.BigEndian.PutUint32(rb[12:16], 72)
	binary.BigEndian.PutUint32(rb[24:28], 881) // ht[0] -> file header at block 881
	binary.BigEndian.PutUint32(rb[blockSize-4:blockSize], stRoot)

	// File header at 881
	fh := img[881*blockSize : 882*blockSize]
	binary.BigEndian.PutUint32(fh[0:4], tHeader)
	binary.BigEndian.PutUint32(fh[4:8], 881) // header_key
	binary.BigEndian.PutUint32(fh[8:12], 1)  // high_seq = 1
	binary.BigEndian.PutUint32(fh[24+71*4:24+72*4], 882) // first data block in last slot
	binary.BigEndian.PutUint32(fh[blockSize-188:blockSize-184], uint32(len(payload)))
	name := "hello.txt"
	fh[blockSize-80] = byte(len(name))
	copy(fh[blockSize-79:], name)
	binary.BigEndian.PutUint32(fh[blockSize-4:blockSize], ^uint32(2)) // -3 = ST_FILE

	// Data block at 882 (FFS = raw payload)
	copy(img[882*blockSize:], payload)
	return img
}

func TestSyntheticADF(t *testing.T) {
	want := []byte("Hello Amiga FFS Disk!")
	img := buildSyntheticADF(want)
	f := New()
	pr := f.Probe(bytes.NewReader(img), int64(len(img)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(img), int64(len(img)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["hello.txt"], want) {
		t.Fatalf("mismatch: got %v", sink.files)
	}
}

func TestSembianceADF(t *testing.T) {
	f := New()
	for _, folder := range []string{"adfOFS", "adfFFS"} {
		dir := filepath.Join("..", "..", "corpus", "sembiance", "files", folder)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Skipf("sembiance %s not present: %v", folder, err)
		}
		probed, extracted, nonDOS := 0, 0, 0
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, de.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", de.Name(), err)
			}
			if len(data) < 4 || string(data[:3]) != "DOS" {
				nonDOS++
				continue
			}
			pr := f.Probe(bytes.NewReader(data), int64(len(data)))
			if pr.Confidence != format.ConfidenceExact {
				t.Logf("%s/%s: non-standard DOS boot/root (Probe=%v)", folder, de.Name(), pr.Confidence)
				continue
			}
			probed++
			sink := &memSink{}
			if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Logf("%s/%s: Extract warning: %v", folder, de.Name(), err)
				continue
			}
			extracted++
		}
		t.Logf("%s: probed=%d extracted=%d nonDOS=%d total=%d", folder, probed, extracted, nonDOS, len(entries))
		if probed == 0 || extracted == 0 {
			t.Errorf("%s: expected real samples extracted", folder)
		}
	}
}

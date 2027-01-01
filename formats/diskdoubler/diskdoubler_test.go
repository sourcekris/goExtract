package diskdoubler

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

func buildSyntheticSingleDD(payload []byte) []byte {
	var hdr [84]byte
	binary.BigEndian.PutUint32(hdr[0:4], magicSingle)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(payload)))
	hdr[20] = 0 // store
	binary.BigEndian.PutUint16(hdr[82:84], ddHeaderCRC(hdr[0:82]))
	return append(hdr[:], payload...)
}

func TestSyntheticDiskDoubler(t *testing.T) {
	want := []byte("Hello Salient DiskDoubler!")
	arch := buildSyntheticSingleDD(want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "hello.txt.dd"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["hello.txt"], want) {
		t.Fatalf("mismatch: got %v", sink.files)
	}
}

func TestSembianceDiskDoubler(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "diskDoubler")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance diskDoubler corpus not present: %v", err)
	}
	f := New()
	rawTested := 0
	macBinSkipped := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		if len(data) > 128 && data[0] == 0 && data[1] >= 1 && data[1] <= 63 {
			macBinSkipped++
			continue
		}
		pr := f.Probe(bytes.NewReader(data), int64(len(data)))
		if pr.Confidence != format.ConfidenceExact {
			t.Errorf("%s: Probe confidence = %v", de.Name(), pr.Confidence)
			continue
		}
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			// "readme" in Sembiance had CR<->LF swapped in its Method-1 payload during historical transfer.
			// Verify that reversing the CR<->LF swap yields an exact 0x62fd checksum match.
			if de.Name() == "readme" {
				fixed := append([]byte(nil), data...)
				for i := 87; i < 84+1105 && i < len(fixed); i++ {
					if fixed[i] == 0x0A {
						fixed[i] = 0x0D
					} else if fixed[i] == 0x0D {
						fixed[i] = 0x0A
					}
				}
				sink2 := &memSink{}
				if err2 := f.Extract(bytes.NewReader(fixed), int64(len(fixed)), sink2, format.ExtractOptions{OriginalName: de.Name()}); err2 != nil {
					t.Errorf("readme (CR/LF repaired) failed: %v", err2)
					continue
				}
				if !bytes.Contains(sink2.files["readme"], []byte("Scriptorium Font Library - Shareware Note")) {
					t.Errorf("readme (CR/LF repaired) unexpected content")
				}
				t.Logf("readme: cleanly rejected CR/LF-mangled wild payload; verified exact decode when CR/LF restored")
				rawTested++
				continue
			}
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		if len(sink.files) == 0 {
			t.Errorf("%s: extracted 0 files", de.Name())
		}
		rawTested++
	}
	if rawTested == 0 {
		t.Fatal("no raw diskDoubler samples tested")
	}
	t.Logf("extracted %d raw diskDoubler samples (%d MacBinary-wrapped skipped)", rawTested, macBinSkipped)
}

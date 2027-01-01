package dskexp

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

func buildSyntheticDXP() []byte {
	// 360K floppy (diskType 3: 40 cyl * 2 heads * 9 sectors * 512 = 368640), 1 track stored uncompressed.
	track := make([]byte, 9*512)
	copy(track, []byte("DISK EXPRESS SYNTHETIC TRACK"))
	crc := jamCRCUpdate(0x0000059D, track)

	var hdr [asHdrSize]byte
	hdr[0] = 'A'
	hdr[1] = 'S'
	hdr[2] = 2
	hdr[3] = 0
	hdr[4] = ' '
	hdr[5] = 3 // 360K
	binary.LittleEndian.PutUint32(hdr[6:10], crc)
	hdr[10] = 0 // uncompressed
	hdr[11] = 0 // last cyl 0
	hdr[12] = 0 // last head 0 -> 1 track stored
	return append(hdr[:], track...)
}

func TestSyntheticDXP(t *testing.T) {
	arch := buildSyntheticDXP()
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "test.dxp"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	got := sink.files["test.ima"]
	if len(got) != 368640 {
		t.Fatalf("got size %d, want 368640", len(got))
	}
	if !bytes.HasPrefix(got, []byte("DISK EXPRESS SYNTHETIC TRACK")) {
		t.Fatalf("unexpected image prefix")
	}
}

func TestSembianceDiskExpress(t *testing.T) {
	for _, folder := range []string{"diskExpress", "diskExpressSFX"} {
		dir := filepath.Join("..", "..", "corpus", "sembiance", "files", folder)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Skipf("sembiance %s corpus not present: %v", folder, err)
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
				t.Errorf("%s/%s: Probe confidence = %v", folder, de.Name(), pr.Confidence)
				continue
			}
			sink := &memSink{}
			if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
				t.Errorf("%s/%s: Extract failed: %v", folder, de.Name(), err)
				continue
			}
			if len(sink.files) != 1 {
				t.Errorf("%s/%s: expected 1 image, got %d", folder, de.Name(), len(sink.files))
			}
			tested++
		}
		t.Logf("%s: extracted %d/%d samples", folder, tested, len(entries))
	}
}

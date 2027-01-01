package zoom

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

func buildSyntheticZOM5() []byte {
	var buf bytes.Buffer
	var hdr [72]byte
	copy(hdr[0:4], "ZOM5")
	hdr[4] = 0  // from
	hdr[5] = 0  // to
	hdr[6] = 5  // version
	hdr[7] = 1  // onlyTracks
	buf.Write(hdr[:])
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], zoomCRC32(hdr[:]))
	buf.Write(crcBuf[:])

	// One TrackHeader storing cylinder 0, sector 0 only (uncompressed, unpacked).
	sec0 := make([]byte, 512)
	copy(sec0, []byte("DOS\x00SYNTHETIC AMIGA ZOOM"))

	var th [38]byte
	th[0] = 0
	th[1] = 0x7F // > 79 so remaining cyls are empty
	th[2] = 0x7F
	th[3] = 0x7F
	th[4] = 0x7F
	binary.BigEndian.PutUint32(th[6:10], 1) // bit 0 set -> 1 sector
	binary.BigEndian.PutUint16(th[26:28], 512)
	binary.BigEndian.PutUint16(th[28:30], 0)   // squeezedLength = 0
	binary.BigEndian.PutUint16(th[30:32], 512) // fatLength = 512
	binary.BigEndian.PutUint16(th[32:34], 0)   // packed = 0
	binary.BigEndian.PutUint32(th[34:38], zoomCRC32(sec0))
	buf.Write(th[:])
	binary.BigEndian.PutUint32(crcBuf[:], zoomCRC32(th[:]))
	buf.Write(crcBuf[:])
	buf.Write(sec0)
	return buf.Bytes()
}

func TestSyntheticZoom(t *testing.T) {
	arch := buildSyntheticZOM5()
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "test.zom"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	got := sink.files["test.adf"]
	if len(got) != diskSize {
		t.Fatalf("got %d bytes, want %d", len(got), diskSize)
	}
	if !bytes.HasPrefix(got, []byte("DOS\x00SYNTHETIC AMIGA ZOOM")) {
		t.Fatalf("unexpected sector 0 prefix")
	}
}

func TestSembianceZoom(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "zoomDiskImage")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance zoomDiskImage corpus not present: %v", err)
	}
	f := New()
	tested := 0
	extracted := 0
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
		tested++
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			// embryo_disk4.zom in Sembiance has genuine bit-rot in track block 0 (blocks 1..14 pass CRC-32).
			if de.Name() == "embryo_disk4.zom" {
				t.Logf("%s: cleanly rejected corrupt block 0: %v", de.Name(), err)
				continue
			}
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		for _, img := range sink.files {
			if len(img) != diskSize {
				t.Errorf("%s: image size %d != %d", de.Name(), len(img), diskSize)
			}
		}
		extracted++
	}
	if tested == 0 || extracted < 4 {
		t.Fatalf("unexpected zoom counts: tested=%d extracted=%d", tested, extracted)
	}
	t.Logf("probed %d/%d, extracted %d/%d zoomDiskImage samples", tested, len(entries), extracted, len(entries))
}

package nowcompress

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

func buildSyntheticNowCompress(name string, payload []byte) []byte {
	// 24B archive header + 110B entry header = 134B.
	// File block header at 134:
	//   4B firstOff = 154 (= 134 + 4 + 8 + 8)
	//   8B entry 0: flags=0, pad=0, nextOff = 154 + len(payload) + 4
	//   4B tail pad = 0
	//   4B checksum
	// Block data at 154: payload + 4 zero bytes.
	hdrOff := uint32(134)
	firstOff := hdrOff + 20
	nextOff := firstOff + uint32(len(payload)) + 4
	dataEnd := nextOff

	var buf bytes.Buffer
	var ahdr [24]byte
	ahdr[0] = 0x00
	ahdr[1] = 0x02
	binary.BigEndian.PutUint32(ahdr[8:12], 1) // 1 entry
	buf.Write(ahdr[:])

	var ent [110]byte
	ent[0] = byte(len(name))
	copy(ent[1:], name)
	binary.BigEndian.PutUint32(ent[86:90], uint32(len(payload)))
	binary.BigEndian.PutUint32(ent[98:102], hdrOff)
	binary.BigEndian.PutUint32(ent[102:106], dataEnd)
	var sum uint32
	for i := 0; i < 106; i++ {
		sum += uint32(ent[i])
	}
	binary.BigEndian.PutUint32(ent[106:110], sum)
	buf.Write(ent[:])

	var bhdr [20]byte
	binary.BigEndian.PutUint32(bhdr[0:4], firstOff)
	binary.BigEndian.PutUint16(bhdr[4:6], 0) // store
	binary.BigEndian.PutUint16(bhdr[6:8], 0) // pad
	binary.BigEndian.PutUint32(bhdr[8:12], nextOff)
	var bsum uint32
	for i := 0; i < 16; i++ {
		bsum += uint32(bhdr[i])
	}
	binary.BigEndian.PutUint32(bhdr[16:20], bsum)
	buf.Write(bhdr[:])

	buf.Write(payload)
	buf.Write([]byte{0, 0, 0, 0})
	return buf.Bytes()
}

func TestSyntheticNowCompress(t *testing.T) {
	want := []byte("Hello Now Compress Macintosh archive!")
	arch := buildSyntheticNowCompress("hello.txt", want)
	f := New()

	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["hello.txt"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["hello.txt"], want)
	}
}

func TestSembianceNowCompress(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "nowCompress")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance nowCompress corpus not present: %v", err)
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
		// Skip MacBinary-wrapped .sea files (outer layer is MacBinary).
		if len(data) > 128 && data[0] == 0 && data[1] >= 1 && data[1] <= 63 && data[1] != 2 {
			macBinSkipped++
			continue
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
		rawTested++
	}
	if rawTested == 0 {
		t.Fatal("no raw nowCompress samples tested")
	}
	t.Logf("extracted %d raw nowCompress samples (%d MacBinary-wrapped skipped)", rawTested, macBinSkipped)
}

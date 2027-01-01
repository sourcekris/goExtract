package spacemaker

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

// buildSyntheticSpacemakerCOM constructs a minimal valid v1.06 Spacemaker COM file
// unpacking to 32 bytes (25-byte preamble + 7 uncompressed bytes).
func buildSyntheticSpacemakerCOM(payload []byte) []byte {
	// Layout:
	// [0..25):   entry stub (smEntrySig + jmp seg/offs to decoderPos1)
	// [25..33):  part2 = 7 literal bytes + 1 control byte ((7<<2)|0 = 28) => part2EndPos = 33
	// [33..58):  part1 = first 25 bytes of payload
	// [58..275): decoderPos1 = 58 (2B 0x5751 + 5B + 6B + 2B 0x8EC5 + ...), decoderPos2 = 65
	var buf [300]byte
	copy(buf[0:10], smEntrySig)
	// jmpPos = 58 => seg=3 (48), offs=10
	binary.LittleEndian.PutUint16(buf[10:12], 3)
	binary.LittleEndian.PutUint16(buf[14:16], 10)
	copy(buf[18:25], "MEMORY$")

	// part2: payload[25:32] (7 bytes) + control byte (7<<2) = 0x1C
	copy(buf[25:32], payload[25:32])
	buf[32] = 7 << 2
	// part1: payload[0:25]
	copy(buf[33:58], payload[0:25])

	// decoderPos1 = 58, decoderPos2 = 65 (v1.06)
	binary.BigEndian.PutUint16(buf[58:60], 0x5751)
	binary.BigEndian.PutUint16(buf[58+13:58+15], 0x8EC5)

	d2 := 65
	binary.BigEndian.PutUint32(buf[d2+26:d2+30], 0x8BC4050A) // COM tag
	// part2EndPos - 1 = 32 -> seg=2, offs=0
	binary.LittleEndian.PutUint16(buf[d2+114:d2+116], 2)
	binary.LittleEndian.PutUint16(buf[d2+119:d2+121], 0)
	// origLen - 1 = 31 -> seg=1, offs=15
	binary.LittleEndian.PutUint16(buf[d2+123:d2+125], 1)
	binary.LittleEndian.PutUint16(buf[d2+128:d2+130], 15)
	return buf[:]
}

func TestSyntheticSpacemaker(t *testing.T) {
	want := []byte("0123456789ABCDEFGHIJKLMNO_SPACE!")
	arch := buildSyntheticSpacemakerCOM(want)
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "demo.com"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.files["demo.unpacked.com"], want) {
		t.Fatalf("mismatch: got %q, want %q", sink.files["demo.unpacked.com"], want)
	}
}

func TestSembianceSpacemaker(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "spacemaker")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance spacemaker corpus not present: %v", err)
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
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no spacemaker samples tested")
	}
	t.Logf("unpacked %d/%d spacemaker samples", tested, len(entries))
}

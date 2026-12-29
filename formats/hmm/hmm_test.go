package hmm

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func buildTestHMM() []byte {
	type rec struct {
		name string
		data []byte
	}
	recs := []rec{
		{name: `assets\alpha.txt`, data: []byte("Alpha HMM payload!\n")},
		{name: `assets\beta.txt`, data: []byte("Beta HMM payload with shared prefix!\n")},
		{name: `readme.txt`, data: []byte("Root readme.\n")},
	}

	// Build prefix-compressed directory first (offsets patched after dirLen known).
	var dir bytes.Buffer
	var prev string
	var offsetPos []int
	for _, r := range recs {
		reuse := 0
		for reuse < len(prev) && reuse < len(r.name) && prev[reuse] == r.name[reuse] {
			reuse++
		}
		dir.WriteByte(byte(len(r.name)))
		dir.WriteByte(byte(reuse))
		dir.WriteString(r.name[reuse:])
		offsetPos = append(offsetPos, dir.Len())
		_ = binary.Write(&dir, binary.LittleEndian, uint32(0)) // placeholder offset
		_ = binary.Write(&dir, binary.LittleEndian, uint32(len(r.data)))
		prev = r.name
	}
	dirBytes := dir.Bytes()
	dataStart := uint32(hmmHeaderSize + len(dirBytes))
	curOff := dataStart
	for i, r := range recs {
		binary.LittleEndian.PutUint32(dirBytes[offsetPos[i]:offsetPos[i]+4], curOff)
		curOff += uint32(len(r.data))
	}

	var out bytes.Buffer
	out.WriteString(hmmMagic)
	_ = binary.Write(&out, binary.LittleEndian, uint32(hmmVersion))
	out.Write(make([]byte, 12))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(recs)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(dirBytes)))
	out.Write(dirBytes)
	for _, r := range recs {
		out.Write(r.data)
	}
	return out.Bytes()
}

func TestHMMRoundTrip(t *testing.T) {
	raw := buildTestHMM()
	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("List len = %d, want 3", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["assets/alpha.txt"]) != "Alpha HMM payload!\n" ||
		string(sink.files["assets/beta.txt"]) != "Beta HMM payload with shared prefix!\n" ||
		string(sink.files["readme.txt"]) != "Root readme.\n" {
		t.Fatalf("extracted mismatch: %+v", sink.files)
	}
}

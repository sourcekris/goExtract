package zooz_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/formats/zooz"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSyntheticZooZ(name string, payload []byte) []byte {
	var hdr [36]byte
	hdr[0] = 0xFE
	hdr[1] = 0x07
	hdr[2] = 0x01
	hdr[3] = 0 // Store
	binary.LittleEndian.PutUint16(hdr[8:10], crc16.ChecksumARC(payload))
	binary.LittleEndian.PutUint32(hdr[10:14], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[14:18], uint32(len(payload)))
	hdr[18] = 1
	hdr[19] = 0
	copy(hdr[22:35], name)
	return append(hdr[:], payload...)
}

func TestSyntheticZooZ(t *testing.T) {
	want := []byte("Zoo Z single-member synthetic test payload!")
	raw := buildSyntheticZooZ("SAMPLE.TXT", want)
	f := zooz.New()
	if res := f.Probe(bytes.NewReader(raw), int64(len(raw))); res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %v, want exact", res.Confidence)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got, ok := sink.Files["SAMPLE.TXT"]; !ok || !bytes.Equal(got, want) {
		t.Fatalf("unexpected output: %v", sink.Files)
	}
}

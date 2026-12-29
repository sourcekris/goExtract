package dwc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildStoredDWC(name string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.Write(payload)

	// 34-byte file header
	var fh [34]byte
	copy(fh[0:12], name)
	binary.LittleEndian.PutUint32(fh[13:17], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fh[21:25], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fh[25:29], 0)
	fh[29] = methodStore
	binary.LittleEndian.PutUint16(fh[32:34], crc16.ChecksumARC(payload))
	buf.Write(fh[:])

	// 27-byte DWC trailer
	var tr [27]byte
	binary.LittleEndian.PutUint16(tr[0:2], 27)
	tr[2] = 34
	binary.LittleEndian.PutUint16(tr[20:22], 1)
	copy(tr[24:27], "DWC")
	buf.Write(tr[:])
	return buf.Bytes()
}

func TestDWCZeroPaddedSFXTrailer(t *testing.T) {
	payload := []byte("DWC SFX ZERO PADDING TEST!")
	raw := buildStoredDWC("TEST.TXT", payload)
	// Append 539 NUL bytes (mirrors real DOS DWC-A495.EXE / dwc-a510.exe SFX padding).
	padded := append(raw, make([]byte, 539)...)

	f := &Format{}
	if pr := f.Probe(bytes.NewReader(padded), int64(len(padded))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(padded DWC) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(padded), int64(len(padded)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(padded DWC): %v", err)
	}
	if !bytes.Equal(sink.Files["TEST.TXT"], payload) {
		t.Fatalf("payload = %q, want %q", sink.Files["TEST.TXT"], payload)
	}
}

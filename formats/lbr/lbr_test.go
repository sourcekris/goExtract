package lbr

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestLBR(withCRC bool) []byte {
	// 1 directory sector (4 slots) + 2 file sectors = 384 bytes.
	buf := make([]byte, 3*sectorSize)

	// Slot 0: directory descriptor
	copy(buf[0:12], dirSignature)
	binary.LittleEndian.PutUint16(buf[12:14], 0)
	binary.LittleEndian.PutUint16(buf[14:16], 1) // 1 dir sector

	// File 1: README.TXT in sector 1
	f1 := []byte("Hello CP/M LBR!")
	sec1 := buf[sectorSize : 2*sectorSize]
	copy(sec1, f1)
	for i := len(f1); i < sectorSize; i++ {
		sec1[i] = 0x1a
	}
	s1 := buf[32:64]
	s1[0] = statusActive
	copy(s1[1:9], "README  ")
	copy(s1[9:12], "TXT")
	binary.LittleEndian.PutUint16(s1[12:14], 1) // offset sector 1
	binary.LittleEndian.PutUint16(s1[14:16], 1) // 1 sector
	if withCRC {
		binary.LittleEndian.PutUint16(s1[16:18], crc16.ChecksumXMODEM(sec1))
	}
	s1[26] = byte(sectorSize - len(f1)) // pad

	// Slot 2: deleted slot (should be skipped)
	s2 := buf[64:96]
	s2[0] = statusDeleted
	copy(s2[1:12], "OLD     BAK")

	// Slot 3: BINFILE (no ext) in sector 2
	f2 := []byte{0x00, 0x01, 0x02, 0xff, 0x1a, 0xfe}
	sec2 := buf[2*sectorSize : 3*sectorSize]
	copy(sec2, f2)
	s3 := buf[96:128]
	s3[0] = statusActive
	copy(s3[1:9], "BINFILE ")
	copy(s3[9:12], "   ")
	binary.LittleEndian.PutUint16(s3[12:14], 2)
	binary.LittleEndian.PutUint16(s3[14:16], 1)
	if withCRC {
		binary.LittleEndian.PutUint16(s3[16:18], crc16.ChecksumXMODEM(sec2))
	}
	s3[26] = byte(sectorSize - len(f2))

	if withCRC {
		dirCRC := crc16.ChecksumXMODEM(buf[:sectorSize])
		binary.LittleEndian.PutUint16(buf[16:18], dirCRC)
	}
	return buf
}

func TestLBRMultiFileAndCRCCheck(t *testing.T) {
	f := &Format{}

	// 1. LUDEF5 archive with CRC-16 -> ConfidenceExact
	data := buildTestLBR(true)
	r := bytes.NewReader(data)
	pr := f.Probe(r, int64(len(data)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(withCRC) = %+v, want Exact", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["readme.txt"]) != "Hello CP/M LBR!" {
		t.Errorf("readme.txt = %q", string(sink.Files["readme.txt"]))
	}
	if !bytes.Equal(sink.Files["binfile"], []byte{0x00, 0x01, 0x02, 0xff, 0x1a, 0xfe}) {
		t.Errorf("binfile = %x", sink.Files["binfile"])
	}

	// 2. Corrupt a payload byte -> CRC mismatch error
	corrupt := append([]byte(nil), data...)
	corrupt[sectorSize] ^= 0xff
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "CRC") {
		t.Fatalf("expected CRC error on corrupt payload, got %v", err)
	}

	// 3. Pre-LUDEF5 archive (zero CRC) -> ConfidenceHeuristic and still extracts cleanly
	noCRC := buildTestLBR(false)
	pr2 := f.Probe(bytes.NewReader(noCRC), int64(len(noCRC)))
	if pr2.Confidence != format.ConfidenceHeuristic {
		t.Fatalf("Probe(noCRC) = %+v, want Heuristic", pr2)
	}
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(noCRC), int64(len(noCRC)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(noCRC) failed: %v", err)
	}
	if string(sink2.Files["readme.txt"]) != "Hello CP/M LBR!" {
		t.Errorf("noCRC readme.txt mismatch")
	}
}

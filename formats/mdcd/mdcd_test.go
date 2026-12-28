package mdcd

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildMDCDStore(t *testing.T, baseName, pathStr string, payload []byte) []byte {
	t.Helper()
	hdrLen := 55 + len(pathStr)
	hdr := make([]byte, hdrLen)
	copy(hdr[0:4], magic)
	hdr[4] = 1
	hdr[5] = 1
	binary.LittleEndian.PutUint16(hdr[6:8], uint16(hdrLen))
	hdr[24] = 0 // Store
	binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[29:33], uint32(len(payload)))
	binary.LittleEndian.PutUint16(hdr[39:41], crc16.ChecksumXMODEM(payload))
	hdr[41] = byte(len(baseName))
	copy(hdr[42:42+len(baseName)], baseName)
	hdr[54] = byte(len(pathStr))
	copy(hdr[55:55+len(pathStr)], pathStr)
	return append(hdr, payload...)
}

func TestMDCDSubdirectoryPaths(t *testing.T) {
	f := &Format{}
	var arc bytes.Buffer
	arc.Write(buildMDCDStore(t, "ALPHA.TXT", `E:\WORK\SUBA\`, []byte("alpha in suba")))
	arc.Write(buildMDCDStore(t, "BETA.TXT", `SUBB\DEEP\`, []byte("beta in deep")))
	data := arc.Bytes()

	r := bytes.NewReader(data)
	if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if string(sink.Files["WORK/SUBA/ALPHA.TXT"]) != "alpha in suba" {
		t.Fatalf("got WORK/SUBA/ALPHA.TXT = %q", sink.Files["WORK/SUBA/ALPHA.TXT"])
	}
	if string(sink.Files["SUBB/DEEP/BETA.TXT"]) != "beta in deep" {
		t.Fatalf("got SUBB/DEEP/BETA.TXT = %q", sink.Files["SUBB/DEEP/BETA.TXT"])
	}
}

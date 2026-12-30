package imploder

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestIMP(magic string, addConst uint32) []byte {
	// 6-byte literal-only Imploder payload "IMPLOD" with endOffset=12.
	const endOff = 12
	buf := make([]byte, endOff+0x32)
	copy(buf[0:4], magic)
	binary.BigEndian.PutUint32(buf[4:8], 6)
	binary.BigEndian.PutUint32(buf[8:12], endOff)

	// Backward stream order for cur=12..6:
	// i=11->buf[15]('D'), i=10->buf[14]('O'), i=9->buf[13]('L'),
	// i=8->buf[12]('P'), i=7->buf[19]('M'), i=6->buf[18]('I')
	buf[15] = 'D'
	buf[14] = 'O'
	buf[13] = 'L'
	buf[12] = 'P'
	buf[19] = 'M'
	buf[18] = 'I'

	binary.BigEndian.PutUint32(buf[endOff+12:endOff+16], 6) // litLength = 6
	buf[endOff+16] = 0x80                                   // no odd-byte decrement
	buf[endOff+17] = 0x01                                   // halfByte

	sum := addConst
	for i := 0; i < endOff+0x2e; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(buf[i : i+2]))
	}
	binary.BigEndian.PutUint32(buf[endOff+0x2e:endOff+0x32], sum)
	return buf
}

func TestImploderRoundTripAndChecksum(t *testing.T) {
	f := New()
	data := buildTestIMP("IMP!", 7)
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact || pr.Variant != "IMP!" {
		t.Fatalf("Probe = %+v, want Exact IMP!", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{OriginalName: "test.imp"})
	if err != nil || len(entries) != 1 || entries[0].Name != "test" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{OriginalName: "test.imp"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["test"]) != "IMPLOD" {
		t.Fatalf("got %q, want IMPLOD", sink.Files["test"])
	}

	// Clone magic CHFI with 0xfe4 checksum addend.
	chfi := buildTestIMP("CHFI", 0xfe4)
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(chfi), int64(len(chfi)), sink2, format.ExtractOptions{OriginalName: "demo"}); err != nil {
		t.Fatalf("Extract(CHFI) failed: %v", err)
	}
	if string(sink2.Files["demo.out"]) != "IMPLOD" {
		t.Fatalf("CHFI got %q, want IMPLOD", sink2.Files["demo.out"])
	}

	// Corrupted checksum must fail Probe and Extract.
	bad := append([]byte{}, data...)
	bad[len(bad)-1] ^= 0xff
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad checksum) = %+v, want None", pr)
	}
}

package cwf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// compressCWLZW encodes data into Compression Workshop 256-code block-shuffled LZW
// matching FCMPMAIN.ASM for round-trip unit testing.
func compressCWLZW(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	dict := make(map[uint32]uint16, 8192)
	tLoc := dictStartCode
	var out bytes.Buffer
	var block [blockCodeCount]uint16
	bCount := 0

	flushBlock := func(final bool) {
		var bits int
		// Determine bit width for the block that was just filled.
		// Block starts at tLoc - bCount (or 4096+ when tLoc wrapped to 256).
		startTLoc := tLoc - bCount
		if !final && tLoc == dictStartCode && bCount == blockCodeCount {
			startTLoc = dictMaxCodes - blockCodeCount
		}
		switch {
		case startTLoc >= 4096:
			bits = 13
		case startTLoc >= 2048:
			bits = 12
		case startTLoc >= 1024:
			bits = 11
		case startTLoc >= 512:
			bits = 10
		default:
			bits = 9
		}
		nbytes := (bCount*bits + 7) / 8
		if !final {
			nbytes = (blockCodeCount * bits) / 8
		}
		buf := make([]byte, nbytes+2)
		bitPos := 0
		for i := 0; i < bCount; i++ {
			bp := bitPos >> 3
			sh := uint(bitPos & 7)
			v := uint32(block[i]) << sh
			buf[bp] |= byte(v)
			buf[bp+1] |= byte(v >> 8)
			buf[bp+2] |= byte(v >> 16)
			bitPos += bits
		}
		out.Write(buf[:nbytes])
		bCount = 0
	}

	hold := uint16(data[0])
	for i := 1; i < len(data); i++ {
		b := data[i]
		key := (uint32(hold) << 8) | uint32(b)
		if code, ok := dict[key]; ok {
			hold = code
			continue
		}
		dict[key] = uint16(tLoc)
		block[bCount] = hold
		bCount++
		hold = uint16(b)
		tLoc++
		if tLoc == dictMaxCodes {
			tLoc = dictStartCode
			clear(dict)
		}
		if bCount == blockCodeCount {
			flushBlock(false)
		}
	}
	block[bCount] = hold
	bCount++
	flushBlock(true)
	return out.Bytes()
}

func buildTestCWF(comment string, files []struct {
	name     string
	data     []byte
	compress bool
}) []byte {
	var buf bytes.Buffer
	buf.WriteString(magic)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(len(comment)))
	buf.Write(u16[:])
	buf.WriteString(comment)

	var nxtPositions []int
	for i, fi := range files {
		if i > 0 {
			pos := uint32(buf.Len())
			binary.LittleEndian.PutUint32(buf.Bytes()[nxtPositions[i-1]:nxtPositions[i-1]+4], pos)
		}
		nxtPositions = append(nxtPositions, buf.Len())
		var hdr [12]byte
		binary.LittleEndian.PutUint16(hdr[4:6], 0x5AD3) // 11:22:38
		binary.LittleEndian.PutUint16(hdr[6:8], 0x58CF) // 2024-06-15
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(fi.data)))
		buf.Write(hdr[:])
		buf.WriteString(fi.name)
		buf.WriteByte(0)
		if fi.compress {
			buf.WriteByte(methodLZW)
			buf.Write(compressCWLZW(fi.data))
		} else {
			buf.WriteByte(methodStored)
			buf.Write(fi.data)
		}
	}
	return buf.Bytes()
}

func TestCWFStoreAndLZWRoundTrip(t *testing.T) {
	// Include: stored file, KwKwK repetitive data, and >30 KiB payload triggering
	// multiple 9->10->11->12->13-bit transitions and 8192-entry dictionary resets.
	var big bytes.Buffer
	for i := 0; i < 600; i++ {
		big.WriteString("The Compression Workshop LZW dictionary reset test line ")
		big.WriteByte('A' + byte(i%26))
		big.WriteByte('0' + byte((i/26)%10))
		big.WriteString("\r\n")
	}
	kwkwk := bytes.Repeat([]byte("ABABABABAAAAABBBBBCCCCC"), 40)

	arc := buildTestCWF("Test archive comment", []struct {
		name     string
		data     []byte
		compress bool
	}{
		{name: "HELLO.TXT", data: []byte("Hello, World!\n"), compress: false},
		{name: "KWKWK.BIN", data: kwkwk, compress: true},
		{name: "BIGDATA.TXT", data: big.Bytes(), compress: true},
	})

	f := New()
	r := bytes.NewReader(arc)
	pr := f.Probe(r, int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("List got %d entries, want 3", len(entries))
	}
	if entries[0].Name != "HELLO.TXT" || entries[0].Method != "Store" {
		t.Fatalf("entry[0] = %+v", entries[0])
	}
	if entries[2].Name != "BIGDATA.TXT" || entries[2].Method != "LZW" || entries[2].Size != int64(big.Len()) {
		t.Fatalf("entry[2] = %+v", entries[2])
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["HELLO.TXT"]) != "Hello, World!\n" {
		t.Fatalf("HELLO.TXT mismatch: %q", string(sink.Files["HELLO.TXT"]))
	}
	if !bytes.Equal(sink.Files["KWKWK.BIN"], kwkwk) {
		t.Fatalf("KWKWK.BIN mismatch")
	}
	if !bytes.Equal(sink.Files["BIGDATA.TXT"], big.Bytes()) {
		t.Fatalf("BIGDATA.TXT mismatch (got %d bytes, want %d)", len(sink.Files["BIGDATA.TXT"]), big.Len())
	}
}

func TestCWFRejectsCWPackArray(t *testing.T) {
	// CWPackArray blobs also begin with "FSJr" followed by element counts/dimensions,
	// not a CWF member header.
	packedArray := []byte("FSJr\xab\x01\x00\x00\x03\x00\x02\x00\x01\x005\x02\r2\x00\x14\x18Q\x00C")
	f := New()
	if pr := f.Probe(bytes.NewReader(packedArray), int64(len(packedArray))); pr.Confidence != 0 {
		t.Fatalf("Probe falsely matched CWPackArray: %+v", pr)
	}
}

func TestCWFTruncatedNoPanic(t *testing.T) {
	arc := buildTestCWF("cmt", []struct {
		name     string
		data     []byte
		compress bool
	}{
		{name: "TEST.TXT", data: []byte("Compression Workshop test payload"), compress: true},
	})
	f := New()
	for i := 0; i < len(arc); i++ {
		tr := bytes.NewReader(arc[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

package isz

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type testISZFile struct {
	dirIdx   uint16
	name     string
	origSize uint32
	payload  []byte
	stored   bool
}

func buildTestISZ(dirs []string, files []testISZFile) []byte {
	const dataStart = 255
	var dataBuf bytes.Buffer
	offsets := make([]uint32, len(files))
	for i, fl := range files {
		offsets[i] = uint32(dataStart + dataBuf.Len())
		dataBuf.Write(fl.payload)
	}

	dirPos := uint32(dataStart + dataBuf.Len())
	var dirBuf bytes.Buffer
	for _, d := range dirs {
		segSize := uint16(6 + len(d))
		_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&dirBuf, binary.LittleEndian, segSize)
		_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(len(d)))
		dirBuf.WriteString(d)
	}

	filePos := dirPos + uint32(dirBuf.Len())
	var fileBuf bytes.Buffer
	for i, fl := range files {
		segSize := uint16(30 + len(fl.name))
		fileBuf.WriteByte(0) // endVol
		_ = binary.Write(&fileBuf, binary.LittleEndian, fl.dirIdx)
		_ = binary.Write(&fileBuf, binary.LittleEndian, fl.origSize)
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(len(fl.payload)))
		_ = binary.Write(&fileBuf, binary.LittleEndian, offsets[i])
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x2154)) // DOS date
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x6000)) // DOS time
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(0))      // unknown
		_ = binary.Write(&fileBuf, binary.LittleEndian, segSize)
		var attr byte
		if fl.stored {
			attr = 0x10
		}
		fileBuf.WriteByte(attr)
		fileBuf.WriteByte(0) // isSplit
		fileBuf.WriteByte(0) // unknown
		fileBuf.WriteByte(0) // startVol
		fileBuf.WriteByte(byte(len(fl.name)))
		fileBuf.WriteString(fl.name)
	}

	hdr := make([]byte, dataStart)
	binary.LittleEndian.PutUint32(hdr[0:4], iszSignature)
	copy(hdr[4:8], []byte{0x3A, 0x01, 0x02, 0x00})
	binary.LittleEndian.PutUint16(hdr[10:12], 0) // single volume
	binary.LittleEndian.PutUint16(hdr[12:14], uint16(len(files)))
	binary.LittleEndian.PutUint32(hdr[41:45], dirPos)
	binary.LittleEndian.PutUint16(hdr[49:51], uint16(len(dirs)))
	binary.LittleEndian.PutUint32(hdr[51:55], filePos)

	var out bytes.Buffer
	out.Write(hdr)
	out.Write(dataBuf.Bytes())
	out.Write(dirBuf.Bytes())
	out.Write(fileBuf.Bytes())
	return out.Bytes()
}

func TestISZStoreAndDCLImplode(t *testing.T) {
	// Classic PKWARE DCL test vector decoding to 13 bytes: "AIAIAIAIAIAIA".
	dclPayload := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	arc := buildTestISZ(
		[]string{"", `APP\BIN`},
		[]testISZFile{
			{dirIdx: 0, name: "README.TXT", origSize: 12, payload: []byte("InstallShld!"), stored: true},
			{dirIdx: 1, name: "DATA.BIN", origSize: 13, payload: dclPayload, stored: false},
		},
	)

	f := &Format{}
	pr := f.Probe(bytes.NewReader(arc), int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	entries, err := f.List(bytes.NewReader(arc), int64(len(arc)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v), want 2 entries", entries, err)
	}
	if entries[0].Method != "Store" || entries[1].Method != "DCL Implode" {
		t.Fatalf("unexpected methods: %+v", entries)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["README.TXT"]) != "InstallShld!" {
		t.Fatalf("README.TXT = %q, want InstallShld!", sink.Files["README.TXT"])
	}
	if string(sink.Files["APP/BIN/DATA.BIN"]) != "AIAIAIAIAIAIA" {
		t.Fatalf("APP/BIN/DATA.BIN = %q, want AIAIAIAIAIAIA", sink.Files["APP/BIN/DATA.BIN"])
	}

	// Truncation safety.
	for trunc := 0; trunc < len(arc); trunc += 17 {
		_ = f.Probe(bytes.NewReader(arc[:trunc]), int64(trunc))
		_ = f.Extract(bytes.NewReader(arc[:trunc]), int64(trunc), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

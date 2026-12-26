package arcfs

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildArcFSRecord(infoByte byte, name string, origLen uint32, loadAddr, execAddr uint32, crcVal uint16, lzwBits byte, compLen uint32, infoWord uint32) []byte {
	var rec [arcfsEntrySize]byte
	rec[0] = infoByte
	copy(rec[1:12], name)
	binary.LittleEndian.PutUint32(rec[12:16], origLen)
	binary.LittleEndian.PutUint32(rec[16:20], loadAddr)
	binary.LittleEndian.PutUint32(rec[20:24], execAddr)
	attribs := (uint32(crcVal) << 16) | (uint32(lzwBits) << 8) | 0x03
	binary.LittleEndian.PutUint32(rec[24:28], attribs)
	binary.LittleEndian.PutUint32(rec[28:32], compLen)
	binary.LittleEndian.PutUint32(rec[32:36], infoWord)
	return rec[:]
}

func TestArcFSStoreRLE90AndDirectories(t *testing.T) {
	file1 := []byte("ARCFS-STORE")
	file2Orig := []byte("XXXXXXYYYYYY")
	file2Packed := []byte{'X', 0x90, 6, 'Y', 0x90, 6}

	var dirTable bytes.Buffer
	// 1. Root stored file
	dirTable.Write(buildArcFSRecord(arcfsStore, "README", uint32(len(file1)), 0xFFFFFF48, 0x12345678, crc16.ChecksumARC(file1), 0, uint32(len(file1)), 0))
	// 2. Subdirectory "Sub"
	dirTable.Write(buildArcFSRecord(arcfsStore, "Sub", 0, 0xFFFFFF48, 0x12345678, 0, 0, 0, 0x80000000))
	// 3. RLE90 file inside Sub
	dirTable.Write(buildArcFSRecord(arcfsPacked, "PACKED", uint32(len(file2Orig)), 0xFFFFFF48, 0x12345678, crc16.ChecksumARC(file2Orig), 0, uint32(len(file2Packed)), uint32(len(file1))))
	// 4. End of directory marker
	var endRec [arcfsEntrySize]byte
	endRec[0] = arcfsEndDir
	dirTable.Write(endRec[:])

	var hdr [arcfsHeaderSize]byte
	copy(hdr[:8], arcfsMagic[:])
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(dirTable.Len()))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(arcfsHeaderSize+dirTable.Len()))
	binary.LittleEndian.PutUint32(hdr[16:20], 100) // v1.00
	binary.LittleEndian.PutUint32(hdr[20:24], 100)
	binary.LittleEndian.PutUint32(hdr[24:28], 0) // format version 0

	var arc bytes.Buffer
	arc.Write(hdr[:])
	arc.Write(dirTable.Bytes())
	arc.Write(file1)
	arc.Write(file2Packed)
	raw := arc.Bytes()

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "ArcFS v1.00" {
		t.Fatalf("Probe = %+v, want Exact ArcFS v1.00", pr)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%+v, %v), want 3 entries", entries, err)
	}
	if !entries[1].IsDir || entries[1].Name != "Sub" {
		t.Fatalf("expected Sub dir entry, got %+v", entries[1])
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["README"]) != "ARCFS-STORE" {
		t.Fatalf("README = %q, want ARCFS-STORE", sink.Files["README"])
	}
	if string(sink.Files["Sub/PACKED"]) != "XXXXXXYYYYYY" {
		t.Fatalf("Sub/PACKED = %q, want XXXXXXYYYYYY", sink.Files["Sub/PACKED"])
	}
}

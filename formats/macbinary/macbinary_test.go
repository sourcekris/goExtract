package macbinary

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestMacBinaryIconTrailingCR(t *testing.T) {
	var hdr [128]byte
	name := "Icon\r"
	hdr[1] = byte(len(name))
	copy(hdr[2:], name)
	copy(hdr[65:69], "ICON")
	copy(hdr[69:73], "MACS")
	hdr[122] = 129
	hdr[123] = 129
	binary.BigEndian.PutUint16(hdr[124:126], crc16.ChecksumXMODEM(hdr[:124]))

	f := &Format{}
	entries, err := f.List(bytes.NewReader(hdr[:]), int64(len(hdr)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "Icon" {
		t.Fatalf("entries = %+v, want single entry named Icon (CR stripped)", entries)
	}
}

package cpio_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	cpiofmt "github.com/sourcekris/goExtract/formats/cpio"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func writeNewcEntry(buf *bytes.Buffer, name string, mode uint32, data []byte) {
	fmt.Fprintf(buf, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		1, mode, 0, 0, 1, 1700000000, len(data), 0, 0, 0, 0, len(name)+1, 0)
	buf.WriteString(name)
	buf.WriteByte(0)
	pad4(buf)
	buf.Write(data)
	pad4(buf)
}

func writeODCEntry(buf *bytes.Buffer, name string, mode uint32, data []byte) {
	fmt.Fprintf(buf, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o",
		0, 1, mode, 0, 0, 1, 0, 1700000000, len(name)+1, len(data))
	buf.WriteString(name)
	buf.WriteByte(0)
	buf.Write(data)
}

func writeBinLEEntry(buf *bytes.Buffer, name string, mode uint16, data []byte) {
	var hdr [26]byte
	binary.LittleEndian.PutUint16(hdr[0:2], 0o070707)
	binary.LittleEndian.PutUint16(hdr[6:8], mode)
	binary.LittleEndian.PutUint16(hdr[20:22], uint16(len(name)+1))
	binary.LittleEndian.PutUint16(hdr[22:24], uint16(len(data)>>16))
	binary.LittleEndian.PutUint16(hdr[24:26], uint16(len(data)&0xffff))
	buf.Write(hdr[:])
	buf.WriteString(name)
	buf.WriteByte(0)
	if buf.Len()%2 == 1 {
		buf.WriteByte(0)
	}
	buf.Write(data)
	if buf.Len()%2 == 1 {
		buf.WriteByte(0)
	}
}

func TestCPIOAllVariants(t *testing.T) {
	f := &cpiofmt.Format{}

	var newc bytes.Buffer
	writeNewcEntry(&newc, "sub", 0o040755, nil)
	writeNewcEntry(&newc, "sub/a.txt", 0o100644, []byte("newc payload"))
	writeNewcEntry(&newc, "sym", 0o120777, []byte("/etc/passwd")) // symlink skipped
	writeNewcEntry(&newc, "TRAILER!!!", 0, nil)

	var odc bytes.Buffer
	writeODCEntry(&odc, "sub/a.txt", 0o100644, []byte("odc payload"))
	writeODCEntry(&odc, "TRAILER!!!", 0, nil)

	var bin bytes.Buffer
	writeBinLEEntry(&bin, "sub/a.txt", 0o100644, []byte("bin payload"))
	writeBinLEEntry(&bin, "TRAILER!!!", 0, nil)

	for _, tc := range []struct {
		name        string
		data        []byte
		wantVariant string
		wantBody    string
	}{
		{"SVR4_newc", newc.Bytes(), "SVR4 newc", "newc payload"},
		{"POSIX_odc", odc.Bytes(), "POSIX odc", "odc payload"},
		{"Binary_LE", bin.Bytes(), "Binary LE", "bin payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(tc.data)
			sz := int64(len(tc.data))
			pr := f.Probe(r, sz)
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVariant {
				t.Fatalf("Probe = %+v, want Exact %q", pr, tc.wantVariant)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			if string(sink.Files["sub/a.txt"]) != tc.wantBody {
				t.Fatalf("sub/a.txt = %q, want %q", string(sink.Files["sub/a.txt"]), tc.wantBody)
			}
			if _, ok := sink.Files["sym"]; ok {
				t.Fatalf("symlink should have been skipped")
			}
		})
	}
}

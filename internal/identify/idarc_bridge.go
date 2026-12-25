package identify

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/idarc/lib/idarc"
)

type systemSig struct {
	id      string
	name    string
	offset  int64
	pattern []byte
}

// commonSystemSigs detects standard formats covered by system packages/tools
// (explicit non-goals for native re-implementation in goExtract), independently
// of file extension.
var commonSystemSigs = []systemSig{
	{id: "zip", name: "ZIP", offset: 0, pattern: []byte("PK\x03\x04")},
	{id: "zip", name: "ZIP", offset: 0, pattern: []byte("PK\x05\x06")},
	{id: "zip", name: "ZIP", offset: 0, pattern: []byte("PK00PK")},
	{id: "gzip", name: "GZIP", offset: 0, pattern: []byte{0x1f, 0x8b, 0x08}},
	{id: "compress", name: "Unix compress (.Z)", offset: 0, pattern: []byte{0x1f, 0x9d}},
	{id: "bzip2", name: "BZip2", offset: 0, pattern: []byte("BZh")},
	{id: "xz", name: "XZ", offset: 0, pattern: []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}},
	{id: "7z", name: "7-Zip", offset: 0, pattern: []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}},
	{id: "rar", name: "RAR", offset: 0, pattern: []byte{'R', 'a', 'r', '!', 0x1a, 0x07}},
	{id: "rar", name: "RAR (old)", offset: 0, pattern: []byte{'R', 'E', '~', '^'}},
	{id: "zstd", name: "Zstandard", offset: 0, pattern: []byte{0x28, 0xb5, 0x2f, 0xfd}},
	{id: "lz4", name: "LZ4", offset: 0, pattern: []byte{0x04, 0x22, 0x4d, 0x18}},
	{id: "lzip", name: "Lzip", offset: 0, pattern: []byte("LZIP")},
	{id: "lzop", name: "LZOP", offset: 0, pattern: []byte{0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a}},
	{id: "cab", name: "Microsoft CAB", offset: 0, pattern: []byte("MSCF\x00\x00\x00\x00")},
	{id: "ar", name: "Unix AR", offset: 0, pattern: []byte("!<arch>\n")},
	{id: "cpio", name: "CPIO", offset: 0, pattern: []byte("070701")},
	{id: "cpio", name: "CPIO", offset: 0, pattern: []byte("070702")},
	{id: "cpio", name: "CPIO", offset: 0, pattern: []byte("070707")},
	{id: "rpm", name: "RPM", offset: 0, pattern: []byte{0xed, 0xab, 0xee, 0xdb}},
	{id: "tar", name: "TAR (ustar)", offset: 257, pattern: []byte("ustar")},
	{id: "lrzip", name: "LRZIP", offset: 0, pattern: []byte("LRZI")},
	{id: "rzip", name: "RZIP", offset: 0, pattern: []byte("RZIP")},
	{id: "zpaq", name: "ZPAQ", offset: 0, pattern: []byte("7kSt")},
	{id: "arj", name: "ARJ", offset: 0, pattern: []byte{0x60, 0xea}},
}

// idarcSystemTypes classifies idarc archive types that belong to the common
// system-package non-goal set.
var idarcSystemTypes = map[idarc.ArchiveType]bool{
	idarc.ZIP:          true,
	idarc.PKZip6BZip2:  true,
	idarc.GZIP:         true,
	idarc.TGZ:          true,
	idarc.BZip:         true,
	idarc.BZip2:        true,
	idarc.TAR:               true,
	idarc.ArchiveType(180):  true, // 7z (_7z is unexported in idarc)
	idarc.RAR:               true,
	idarc.CAB:          true,
	idarc.LZO:          true,
	idarc.RPM:          true,
	idarc.ARJ:          true,
	idarc.ACE:          true,
	idarc.Stuffit:      true,
	idarc.MSCompress:   true,
	idarc.NullSoftInstaller: true,
}

func detectCommonSystem(r io.ReaderAt, size int64) (id, name string, ok bool) {
	headLen := int64(512)
	if size < headLen {
		headLen = size
	}
	if headLen <= 0 {
		return "", "", false
	}
	buf := make([]byte, headLen)
	n, err := r.ReadAt(buf, 0)
	if err != nil && err != io.EOF && n == 0 {
		return "", "", false
	}
	buf = buf[:n]

	for _, sig := range commonSystemSigs {
		end := sig.offset + int64(len(sig.pattern))
		if end <= int64(len(buf)) && bytes.Equal(buf[sig.offset:end], sig.pattern) {
			// Guard BZip2 level byte '1'-'9'.
			if sig.id == "bzip2" && (len(buf) < 4 || buf[3] < '1' || buf[3] > '9') {
				continue
			}
			return sig.id, sig.name, true
		}
	}
	return "", "", false
}

// detectViaIDArc runs github.com/sourcekris/idarc against the stream as a broad
// fallback for 190+ legacy and standard archive formats.
func detectViaIDArc(r io.ReaderAt, size int64, filePath string, offset int64) (idarc.ArchiveType, string, bool) {
	if size-offset <= 0 {
		return idarc.Invalid, "", false
	}

	bufLen := int64(255)
	if size-offset < bufLen {
		bufLen = size - offset
	}
	buf := make([]byte, bufLen)
	n, err := r.ReadAt(buf, offset)
	if err != nil && err != io.EOF && n == 0 {
		return idarc.Invalid, "", false
	}
	buf = buf[:n]

	det := &idarc.Detector{
		Path:   filePath,
		IDStr:  buf,
		Size:   size,
		Offset: offset,
	}

	res := det.Detect()
	if res.Type == idarc.Invalid || res.Type == idarc.FileNotFound {
		return idarc.Invalid, "", false
	}

	// Guard against overly loose 1-2 byte heuristics in idarc that can false-positive
	// on arbitrary binary data or headerless compressed streams.
	if res.Type == idarc.ACB && !strings.EqualFold(filepath.Ext(filePath), ".acb") {
		return idarc.Invalid, "", false
	}
	if res.Type == idarc.ARC && !looksLikeValidARC(buf) {
		return idarc.Invalid, "", false
	}
	// Ignore non-archive image/media types that idarc historically reported.
	if res.Type == idarc.GIF || res.Type == idarc.JFIF || res.Type == idarc.HSI {
		return idarc.Invalid, "", false
	}

	name := idarc.PackerNames[res.Type]
	if name == "" {
		name = "unknown"
	}
	return res.Type, name, true
}

func looksLikeValidARC(buf []byte) bool {
	if len(buf) < 29 || buf[0] != 0x1a {
		return false
	}
	method := buf[1]
	if method < 1 || method > 9 {
		return false
	}
	// Bytes 2..14 contain a null-terminated DOS 8.3 filename; at least first byte printable ASCII.
	if buf[2] < 0x21 || buf[2] > 0x7e {
		return false
	}
	hasNull := false
	for i := 2; i < 15; i++ {
		if buf[i] == 0 {
			hasNull = true
			break
		}
		if buf[i] < 0x20 || buf[i] > 0x7e {
			return false
		}
	}
	return hasNull
}

func isIDArcSystemType(t idarc.ArchiveType) bool {
	return idarcSystemTypes[t]
}

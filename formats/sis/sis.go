// Package sis implements extraction for EPOC / Symbian OS SIS (r3-r6)
// installation packages.
package sis

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	uid2EPOC345 = 0x1000006D
	uid2EPOC6   = 0x10003A12
	uid3SIS     = 0x10000419
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for EPOC/Symbian SIS r3-r6 packages.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "sis" }
func (f *Format) Name() string         { return "EPOC/Symbian SIS" }
func (f *Format) Extensions() []string { return []string{"sis"} }
func (f *Format) Headerless() bool     { return false }

var langCodes = "XXENFRGESPITSWDANOFIAMSFSGPOTUICRUHUDUBLAUBGASNZIFCSSKPLSLTCHKZH" +
	"JATHAFSQAHARHYTLBEBNBGMYCAHRCEIESFETFACFGDKAELCGGUHEHIINGASZKNKK" +
	"KMKOLOLVLTMKMSMLMRMOMNNNBPPAROSRSISOOSLSSHFSXXTATEBOTICTTKUKURXX" +
	"VICYZU"

func lookupLangCode(lc uint16) string {
	if int(lc) >= 99 {
		lc = 0
	}
	return langCodes[2*lc : 2*lc+2]
}

type sisFork struct {
	name     string
	ptr      int64
	compLen  int64
	origLen  int64
	zlibComp bool
}

type sisArchive struct {
	isRel6     bool
	compressed bool
	isUnicode  bool
	forks      []sisFork
}

func readSISString(r io.ReaderAt, size int64, pos, byteLen int64, isUnicode bool) (string, error) {
	if byteLen <= 0 {
		return "", nil
	}
	if byteLen > 4096 || pos < 0 || pos+byteLen > size {
		return "", fmt.Errorf("sis: string at %d len %d out of bounds", pos, byteLen)
	}
	buf := make([]byte, byteLen)
	if _, err := r.ReadAt(buf, pos); err != nil {
		return "", err
	}
	if isUnicode {
		n := len(buf) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(buf[2*i : 2*i+2])
		}
		return strings.TrimRight(string(utf16.Decode(u16)), "\x00"), nil
	}
	return strings.TrimRight(string(buf), "\x00"), nil
}

func sanitizeSISName(src, dest string, fileType uint32, idx int) string {
	s := src
	if s == "" {
		s = dest
	}
	if (fileType == 0 || fileType == 3) && dest != "" {
		s = dest
	}
	s = strings.ReplaceAll(s, `\`, "/")
	// Strip leading drive letters like "!:/" or "C:/" or "!:"
	if len(s) >= 2 && s[1] == ':' {
		s = s[2:]
	}
	s = strings.TrimLeft(s, "/")
	s = path.Clean(s)
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, "../") {
		base := path.Base(s)
		if base == "" || base == "." || base == ".." || base == "/" {
			return fmt.Sprintf("file_%03d.bin", idx)
		}
		return base
	}
	return s
}

func parseSIS(r io.ReaderAt, size int64) (*sisArchive, error) {
	if size < 64 {
		return nil, fmt.Errorf("sis: file too short")
	}
	var hdr [72]byte
	hdrRead := int64(64)
	if size >= 72 {
		hdrRead = 72
	}
	if _, err := r.ReadAt(hdr[:hdrRead], 0); err != nil {
		return nil, err
	}

	uid2 := binary.LittleEndian.Uint32(hdr[4:8])
	uid3 := binary.LittleEndian.Uint32(hdr[8:12])
	uid4 := binary.LittleEndian.Uint32(hdr[12:16])
	if uid3 != uid3SIS || (uid2 != uid2EPOC345 && uid2 != uid2EPOC6) {
		return nil, fmt.Errorf("sis: invalid UIDs")
	}
	// Verify EPOC UID4 checksum (CRC16-XMODEM over even and odd bytes of UID1..UID3).
	var evenBytes, oddBytes [6]byte
	for k := 0; k < 6; k++ {
		evenBytes[k] = hdr[2*k]
		oddBytes[k] = hdr[2*k+1]
	}
	wantUID4 := (uint32(crc16.ChecksumXMODEM(oddBytes[:])) << 16) | uint32(crc16.ChecksumXMODEM(evenBytes[:]))
	if uid4 != wantUID4 {
		return nil, fmt.Errorf("sis: UID4 checksum mismatch (got 0x%08x, want 0x%08x)", uid4, wantUID4)
	}

	isRel6 := uid2 == uid2EPOC6
	if isRel6 && size < 72 {
		return nil, fmt.Errorf("sis: truncated r6 header")
	}

	nLangs := int(binary.LittleEndian.Uint16(hdr[18:20]))
	nFiles := int(binary.LittleEndian.Uint16(hdr[20:22]))
	options := binary.LittleEndian.Uint16(hdr[36:38])
	langsPtr := int64(binary.LittleEndian.Uint32(hdr[48:52]))
	filesPtr := int64(binary.LittleEndian.Uint32(hdr[52:56]))

	if nFiles > 10000 || nLangs > 256 {
		return nil, fmt.Errorf("sis: implausible counts (files=%d, langs=%d)", nFiles, nLangs)
	}
	if nFiles > 0 && (filesPtr < 64 || filesPtr >= size) {
		return nil, fmt.Errorf("sis: files pointer %d out of bounds", filesPtr)
	}

	arch := &sisArchive{
		isRel6:     isRel6,
		compressed: isRel6 && (options&0x0008) == 0,
		isUnicode:  (options & 0x0001) != 0,
	}

	// Read language codes if available.
	var langs []string
	if nLangs > 0 && langsPtr >= 64 && langsPtr+int64(nLangs*2) <= size {
		lbuf := make([]byte, nLangs*2)
		if _, err := r.ReadAt(lbuf, langsPtr); err == nil {
			langs = make([]string, nLangs)
			for i := 0; i < nLangs; i++ {
				langs[i] = lookupLangCode(binary.LittleEndian.Uint16(lbuf[2*i : 2*i+2]))
			}
		}
	}

	// Parse file records.
	pos := filesPtr
	usedNames := make(map[string]int)
	uniqueName := func(name string) string {
		if n, exists := usedNames[name]; !exists {
			usedNames[name] = 1
			return name
		} else {
			usedNames[name] = n + 1
			ext := path.Ext(name)
			stem := strings.TrimSuffix(name, ext)
			return fmt.Sprintf("%s_%d%s", stem, n, ext)
		}
	}

	for idx := 0; idx < nFiles; idx++ {
		if pos+4 > size {
			break
		}
		var rtBuf [4]byte
		if _, err := r.ReadAt(rtBuf[:], pos); err != nil {
			return nil, err
		}
		recType := binary.LittleEndian.Uint32(rtBuf[:])
		pos += 4

		switch recType {
		case 0, 1: // simple file or multi-language file set
			if pos+24 > size {
				return nil, fmt.Errorf("sis: truncated file record %d", idx)
			}
			var fhdr [24]byte
			if _, err := r.ReadAt(fhdr[:], pos); err != nil {
				return nil, err
			}
			pos += 24
			fileType := binary.LittleEndian.Uint32(fhdr[0:4])
			// fhdr[4:8] file details
			srcLen := int64(binary.LittleEndian.Uint32(fhdr[8:12]))
			srcPtr := int64(binary.LittleEndian.Uint32(fhdr[12:16]))
			dstLen := int64(binary.LittleEndian.Uint32(fhdr[16:20]))
			dstPtr := int64(binary.LittleEndian.Uint32(fhdr[20:24]))

			srcName, _ := readSISString(r, size, srcPtr, srcLen, arch.isUnicode)
			dstName, _ := readSISString(r, size, dstPtr, dstLen, arch.isUnicode)
			baseName := sanitizeSISName(srcName, dstName, fileType, idx)

			numForks := 1
			if recType == 1 {
				numForks = nLangs
				if numForks < 1 {
					numForks = 1
				}
			}

			fieldsPerFork := 2
			if isRel6 {
				fieldsPerFork = 3
			}
			tableBytes := int64(numForks * 4 * fieldsPerFork)
			if pos+tableBytes > size {
				return nil, fmt.Errorf("sis: truncated fork table in record %d", idx)
			}
			tbuf := make([]byte, tableBytes)
			if _, err := r.ReadAt(tbuf, pos); err != nil {
				return nil, err
			}
			pos += tableBytes
			if isRel6 {
				// MIME type len + ptr
				if pos+8 > size {
					return nil, fmt.Errorf("sis: truncated MIME fields in record %d", idx)
				}
				pos += 8
			}

			shouldExtract := fileType == 0 || fileType == 1 || fileType == 2 || fileType == 3 || fileType == 5
			if !shouldExtract {
				continue
			}

			for k := 0; k < numForks; k++ {
				flen := int64(binary.LittleEndian.Uint32(tbuf[4*k : 4*k+4]))
				fptr := int64(binary.LittleEndian.Uint32(tbuf[4*(numForks+k) : 4*(numForks+k)+4]))
				origLen := flen
				if isRel6 {
					origLen = int64(binary.LittleEndian.Uint32(tbuf[4*(2*numForks+k) : 4*(2*numForks+k)+4]))
				}
				if fptr < 0 || flen < 0 || fptr+flen > size {
					continue
				}
				if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
					return nil, fmt.Errorf("sis: %w", err)
				}
				name := baseName
				if recType == 1 && k < len(langs) && langs[k] != "" {
					dir, fn := path.Split(baseName)
					name = dir + langs[k] + "." + fn
				}
				arch.forks = append(arch.forks, sisFork{
					name:     uniqueName(name),
					ptr:      fptr,
					compLen:  flen,
					origLen:  origLen,
					zlibComp: arch.compressed,
				})
			}

		case 2: // options record (nOptions * nLangs len+ptr pairs)
			if pos+4 > size {
				return nil, fmt.Errorf("sis: truncated options record %d", idx)
			}
			var nOptBuf [4]byte
			if _, err := r.ReadAt(nOptBuf[:], pos); err != nil {
				return nil, err
			}
			pos += 4
			nOpts := int64(binary.LittleEndian.Uint32(nOptBuf[:]))
			if nOpts < 0 || nOpts > 10000 {
				return nil, fmt.Errorf("sis: invalid options count %d", nOpts)
			}
			skip := nOpts * int64(nLangs) * 8
			if pos+skip > size {
				return nil, fmt.Errorf("sis: truncated options table")
			}
			pos += skip

		case 3, 4: // *if*, *elseif*
			if pos+4 > size {
				return nil, fmt.Errorf("sis: truncated conditional record %d", idx)
			}
			var clenBuf [4]byte
			if _, err := r.ReadAt(clenBuf[:], pos); err != nil {
				return nil, err
			}
			pos += 4
			clen := int64(binary.LittleEndian.Uint32(clenBuf[:]))
			if clen < 0 || pos+clen > size {
				return nil, fmt.Errorf("sis: conditional expression out of bounds")
			}
			pos += clen

		case 5, 6: // *else*, *endif*
			// no extra payload

		default:
			return nil, fmt.Errorf("sis: unsupported record type 0x%x", recType)
		}
	}

	return arch, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arch, err := parseSIS(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "EPOC r3-r5"
	if arch.isRel6 {
		v = "EPOC r6"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arch, err := parseSIS(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(arch.forks))
	for i, fk := range arch.forks {
		m := "Store"
		if fk.zlibComp {
			m = "Zlib"
		}
		entries[i] = format.Entry{
			Name:           fk.name,
			Size:           fk.origLen,
			CompressedSize: fk.compLen,
			Method:         m,
		}
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arch, err := parseSIS(r, size)
	if err != nil {
		return err
	}
	for _, fk := range arch.forks {
		m := "Store"
		if fk.zlibComp {
			m = "Zlib"
		}
		entry := format.Entry{
			Name:           fk.name,
			Size:           fk.origLen,
			CompressedSize: fk.compLen,
			Method:         m,
		}
		if fk.compLen == 0 {
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		raw, err := archiveutil.ReadSlice(r, size, fk.ptr, fk.compLen)
		if err != nil {
			return fmt.Errorf("sis: read %q: %w", fk.name, err)
		}
		if !fk.zlibComp {
			if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
				return err
			}
			continue
		}
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("sis: zlib init %q: %w", fk.name, err)
		}
		out, err := io.ReadAll(io.LimitReader(zr, fk.origLen+1))
		cerr := zr.Close()
		if err != nil {
			return fmt.Errorf("sis: zlib read %q: %w", fk.name, err)
		}
		if cerr != nil && int64(len(out)) != fk.origLen {
			return fmt.Errorf("sis: zlib close %q: %w", fk.name, cerr)
		}
		entry.Size = int64(len(out))
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

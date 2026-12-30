package identify

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
	"github.com/sourcekris/idarc/lib/idarc"
)

type systemFormatMeta struct {
	id   string
	name string
}

// idarcSystemMeta maps idarc ArchiveTypes belonging to the common system-package
// non-goal set to goExtract's canonical short IDs and display names.
var idarcSystemMeta = map[idarc.ArchiveType]systemFormatMeta{
	idarc.SevenZip:          {id: "7z", name: "7-Zip"},
	idarc.RAR:               {id: "rar", name: "RAR"},
	idarc.Zstd:              {id: "zstd", name: "Zstandard"},
	idarc.LZ4:               {id: "lz4", name: "LZ4"},
	idarc.MozLZ4:            {id: "mozlz4", name: "Mozilla LZ4"},
	idarc.Snappy:            {id: "snappy", name: "Snappy Framed"},
	idarc.LZO:               {id: "lzop", name: "LZOP"},
	idarc.CAB:               {id: "cab", name: "Microsoft CAB"},
	idarc.InstallShieldCAB:  {id: "iscab", name: "InstallShield CAB"},
	idarc.CHM:               {id: "chm", name: "Microsoft HTML Help (CHM)"},
	idarc.MSI:               {id: "msi", name: "Microsoft Windows Installer (MSI)"},
	idarc.InnoSetup:         {id: "innosetup", name: "Inno Setup Installer"},
	idarc.NullSoftInstaller: {id: "nsis", name: "Nullsoft NSIS Installer"},
	idarc.RPM:               {id: "rpm", name: "RPM"},
	idarc.LRZIP:             {id: "lrzip", name: "LRZIP"},
	idarc.RZIP:              {id: "rzip", name: "RZIP"},
	idarc.ZPAQ:              {id: "zpaq", name: "ZPAQ"},
	idarc.PAR2:              {id: "par2", name: "PAR2 Recovery Volume"},
	idarc.ARJ:               {id: "arj", name: "ARJ"},
	idarc.BZip:              {id: "bzip", name: "BZip"},
	idarc.WIM:               {id: "wim", name: "Windows Imaging Format (WIM)"},
	idarc.SquashFS:          {id: "squashfs", name: "SquashFS"},
	idarc.CramFS:            {id: "cramfs", name: "Linux CramFS"},
	idarc.ROMFS:             {id: "romfs", name: "Linux ROMFS"},
	idarc.JFFS2:             {id: "jffs2", name: "Linux JFFS2 Filesystem"},
	idarc.ExtFS:             {id: "extfs", name: "Linux ext2/ext3/ext4 Filesystem"},
	idarc.UFS:               {id: "ufs", name: "Unix UFS Filesystem"},
	idarc.ISO9660:           {id: "iso", name: "ISO 9660 Disc Image"},
	idarc.UDF:               {id: "udf", name: "UDF Disc Image"},
	idarc.DMG:               {id: "dmg", name: "Apple Disk Image (DMG)"},
	idarc.VHD:               {id: "vhd", name: "Virtual Hard Disk (VHD)"},
	idarc.VHDX:              {id: "vhdx", name: "Microsoft VHDX Virtual Disk"},
	idarc.VMDK:              {id: "vmdk", name: "VMware Virtual Disk (VMDK)"},
	idarc.QCOW:              {id: "qcow", name: "QEMU QCOW Disk Image"},
	idarc.VDI:               {id: "vdi", name: "VirtualBox Disk Image (VDI)"},
	idarc.NRG:               {id: "nrg", name: "Nero CD/DVD Image (NRG)"},
	idarc.MDF:               {id: "mdf", name: "Alcohol 120% Disc Image (MDF)"},
	idarc.Shar:              {id: "shar", name: "Unix Shell Archive (shar)"},
}

func systemMetaFor(t idarc.ArchiveType) (id, name string) {
	if meta, ok := idarcSystemMeta[t]; ok {
		return meta.id, meta.name
	}
	name = idarc.PackerNames[t]
	if name == "" {
		name = "unknown"
	}
	return strings.ToLower(strings.ReplaceAll(name, " ", "_")), name
}

func detectSystemFormat(r io.ReaderAt, size int64) (id, name, source string, ok bool) {
	typ, src, matched := idarc.DetectSystem(r, size)
	if !matched {
		return "", "", "", false
	}
	id, name = systemMetaFor(typ)
	return id, name, src, true
}

func detectSystemSFXFormat(r io.ReaderAt, size int64, exactOffsets []int64) (Match, bool) {
	typ, src, off, matched := idarc.DetectSystemSFX(r, size, exactOffsets)
	if !matched {
		return Match{}, false
	}
	id, name := systemMetaFor(typ)
	return Match{
		Kind:       KindSystemPackage,
		ID:         id,
		Name:       name,
		Confidence: format.ConfidenceExact,
		Source:     src,
		DataOffset: off,
	}, true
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
		Path:   filepath.Base(filePath),
		IDStr:  buf,
		Size:   int64(len(buf)),
		Offset: offset,
		Reader: bytes.NewReader(buf),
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
	if (res.Type == idarc.ARC || res.Type == idarc.PAK) && !looksLikeValidARC(buf) {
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
	if method < 1 || method > 11 {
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
	_, ok := idarcSystemMeta[t]
	return ok
}

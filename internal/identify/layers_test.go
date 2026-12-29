package identify_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
)

const (
	// Real GNU tar (ustar) compressed with bzip2.
	realTarBz2B64 = "QlpoOTFBWSZTWT1MNvYAAHh7hMIQAEBAAX+AABBibJ5AAACACCAAdQlU8keo0Aep6gAElT1GgGgAPSaT9e5qUIK4AJGUDKI1RhQkgZ2KWZ/KrSsUNQoiE9FyeGpIZJ2CyGExatJCjnP2yuVS68HJHJ9PuX09IpIPxdyRThQkD1MNvYA="
	// Real GNU tar --format=v7 (no "ustar" magic) compressed with Unix compress (.Z).
	realV7TarZB64 = "H52QaNK4oIOHDoCDCBMqXMiwocOHECNKRAijIgwbNGgAsBjjRg0YGyt2/BjSoskYMgDEqDEjRsaLMmykrFjDxg2NICbq3Mmzp8+fQIMKHUq0qNGjSCOiKcOGzRsQdMLIUZC0qtWrWLNq3cq1q9evYMOKHUu2rNmzaNOqXcu2rdu3cOPKnUu3rt27ePPq3cu3r9+/gAMLHky4sOHDiBMrXsy4sePHkCNLnky5suXLmDNr3sy5s+fPoEOLHk26tOnTqFOrXs26tevXsGPLnk27tu3buHPr3s27t+/fwIMLH04c"
)

func buildV7Tar(name string, payload []byte) []byte {
	var hdr [512]byte
	copy(hdr[0:100], name)
	copy(hdr[100:108], fmt.Sprintf("%07o\x00", 0o644))
	copy(hdr[108:116], fmt.Sprintf("%07o\x00", 0))
	copy(hdr[116:124], fmt.Sprintf("%07o\x00", 0))
	copy(hdr[124:136], fmt.Sprintf("%011o\x00", len(payload)))
	copy(hdr[136:148], fmt.Sprintf("%011o\x00", 1700000000))
	for i := 148; i < 156; i++ {
		hdr[i] = ' '
	}
	hdr[156] = '0'
	var sum int
	for _, b := range hdr {
		sum += int(b)
	}
	copy(hdr[148:156], fmt.Sprintf("%06o\x00 ", sum))

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(payload)
	if rem := len(payload) % 512; rem != 0 {
		out.Write(make([]byte, 512-rem))
	}
	out.Write(make([]byte, 1024)) // two zero EOF blocks
	return out.Bytes()
}

func buildUstarTar(name string, payload []byte) []byte {
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	_ = tw.WriteHeader(&tar.Header{
		Name:   name,
		Mode:   0o644,
		Size:   int64(len(payload)),
		Format: tar.FormatUSTAR,
	})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	return out.Bytes()
}

func buildGzip(data []byte) []byte {
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	_, _ = gw.Write(data)
	_ = gw.Close()
	return out.Bytes()
}

func buildMacBinaryII(name string, dataFork []byte) []byte {
	var hdr [128]byte
	hdr[1] = byte(len(name))
	copy(hdr[2:65], name)
	copy(hdr[65:69], "SITD")
	copy(hdr[69:73], "SIT!")
	binary.BigEndian.PutUint32(hdr[83:87], uint32(len(dataFork)))
	hdr[122] = 129 // MacBinary II version
	hdr[123] = 129
	binary.BigEndian.PutUint16(hdr[124:126], crc16.ChecksumXMODEM(hdr[:124]))

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(dataFork)
	if rem := len(dataFork) % 128; rem != 0 {
		out.Write(make([]byte, 128-rem))
	}
	return out.Bytes()
}

func buildAppleSingle(dataFork []byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(0x00051600)) // AppleSingle magic
	_ = binary.Write(&out, binary.BigEndian, uint32(0x00020000)) // version 2
	out.Write(make([]byte, 16))                                  // filler
	_ = binary.Write(&out, binary.BigEndian, uint16(1))          // 1 entry
	// Entry 1: Data Fork at offset 26 + 12 = 38
	_ = binary.Write(&out, binary.BigEndian, uint32(1))
	_ = binary.Write(&out, binary.BigEndian, uint32(38))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(dataFork)))
	out.Write(dataFork)
	return out.Bytes()
}

func buildUUencode(name string, payload []byte) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "begin 644 %s\n", name)
	encByte := func(v byte) byte {
		if v == 0 {
			return '`'
		}
		return v + 32
	}
	for i := 0; i < len(payload); i += 45 {
		chunk := payload[i:]
		if len(chunk) > 45 {
			chunk = chunk[:45]
		}
		out.WriteByte(encByte(byte(len(chunk))))
		for j := 0; j < len(chunk); j += 3 {
			var b0, b1, b2 byte
			b0 = chunk[j]
			if j+1 < len(chunk) {
				b1 = chunk[j+1]
			}
			if j+2 < len(chunk) {
				b2 = chunk[j+2]
			}
			out.WriteByte(encByte(b0 >> 2))
			out.WriteByte(encByte(((b0 & 0x03) << 4) | (b1 >> 4)))
			out.WriteByte(encByte(((b1 & 0x0f) << 2) | (b2 >> 6)))
			out.WriteByte(encByte(b2 & 0x3f))
		}
		out.WriteByte('\n')
	}
	out.WriteString("`\nend\n")
	return out.Bytes()
}

func TestStructuralAndEOFSystemSignatures(t *testing.T) {
	// 1. Pre-POSIX V7 TAR (no "ustar" magic)
	v7Tar := buildV7Tar("hello.txt", []byte("classic v7 tar payload"))

	// 2. ISO 9660 standard 2048-byte sector at 0x8000
	isoStd := make([]byte, 0x8800)
	isoStd[0x8000] = 0x01
	copy(isoStd[0x8001:0x8006], "CD001")
	isoStd[0x8006] = 0x01

	// 3. Raw 2352-byte CD-ROM ISO at sector 16
	isoRaw := make([]byte, 16*2352+64)
	copy(isoRaw[16*2352:16*2352+12], []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00})
	isoRaw[16*2352+16] = 0x01
	copy(isoRaw[16*2352+17:16*2352+22], "CD001")
	isoRaw[16*2352+22] = 0x01

	// 4. UDF optical disc image (BEA01 at 0x8000)
	udfImg := make([]byte, 0x8800)
	udfImg[0x8000] = 0x00
	copy(udfImg[0x8001:0x8006], "BEA01")
	udfImg[0x8006] = 0x01

	// 5. Apple UDIF DMG ("koly" 512-byte EOF trailer)
	dmg := make([]byte, 2048)
	copy(dmg[len(dmg)-512:], "koly")
	binary.BigEndian.PutUint32(dmg[len(dmg)-508:], 4)
	binary.BigEndian.PutUint32(dmg[len(dmg)-504:], 512)

	// 6. Microsoft VHD ("conectix" 512-byte EOF footer)
	vhd := make([]byte, 2048)
	copy(vhd[len(vhd)-512:], "conectix")
	binary.BigEndian.PutUint32(vhd[len(vhd)-500:], 0x00010000)

	// 7. SquashFS, WIM, XAR
	sqfs := make([]byte, 96)
	copy(sqfs[:4], "hsqs")
	binary.LittleEndian.PutUint16(sqfs[28:30], 4)

	wim := make([]byte, 64)
	copy(wim[:8], "MSWIM\x00\x00\x00")

	var tocZ bytes.Buffer
	tocW := zlib.NewWriter(&tocZ)
	tocXML := []byte(`<xar><toc></toc></xar>`)
	_, _ = tocW.Write(tocXML)
	_ = tocW.Close()
	var xarBuf bytes.Buffer
	xarBuf.WriteString("xar!")
	_ = binary.Write(&xarBuf, binary.BigEndian, uint16(28))
	_ = binary.Write(&xarBuf, binary.BigEndian, uint16(1))
	_ = binary.Write(&xarBuf, binary.BigEndian, uint64(tocZ.Len()))
	_ = binary.Write(&xarBuf, binary.BigEndian, uint64(len(tocXML)))
	_ = binary.Write(&xarBuf, binary.BigEndian, uint32(1))
	xarBuf.Write(tocZ.Bytes())
	xar := xarBuf.Bytes()

	// 8. Python zipapp (shebang preamble + real ZIP archive)
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	fw, _ := zw.Create("__main__.py")
	_, _ = fw.Write([]byte("print('hello zipapp')\n"))
	_ = zw.Close()
	zipapp := append([]byte("#!/usr/bin/env python3\n"), zb.Bytes()...)

	cases := []struct {
		name       string
		data       []byte
		wantKind   identify.Kind
		wantID     string
		wantSource string
	}{
		{"V7_TAR", v7Tar, identify.KindNative, "tar", "probe"},
		{"ISO9660_Standard", isoStd, identify.KindSystemPackage, "iso", "system-offset"},
		{"ISO9660_Raw2352", isoRaw, identify.KindSystemPackage, "iso", "system-offset"},
		{"UDF_Disc", udfImg, identify.KindSystemPackage, "udf", "system-offset"},
		{"Apple_DMG_EOF", dmg, identify.KindSystemPackage, "dmg", "system-eof"},
		{"Microsoft_VHD_EOF", vhd, identify.KindSystemPackage, "vhd", "system-eof"},
		{"SquashFS", sqfs, identify.KindSystemPackage, "squashfs", "system-magic"},
		{"Windows_WIM", wim, identify.KindSystemPackage, "wim", "system-magic"},
		{"Apple_XAR", xar, identify.KindNative, "xar", "probe"},
		{"Python_ZipApp_EOF", zipapp, identify.KindNative, "zip", "probe"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := identify.Identify(bytes.NewReader(tc.data), int64(len(tc.data)), "mystery.bin", "")
			if err != nil {
				t.Fatalf("Identify error: %v", err)
			}
			if m.Kind != tc.wantKind || m.ID != tc.wantID || m.Source != tc.wantSource {
				t.Fatalf("Identify = {Kind:%s ID:%s Source:%s}, want {Kind:%s ID:%s Source:%s}",
					m.Kind, m.ID, m.Source, tc.wantKind, tc.wantID, tc.wantSource)
			}
		})
	}

	// Negative controls: corrupt V7 TAR checksum and decoy EOCD without valid Central Directory must NOT match.
	badV7 := append([]byte(nil), v7Tar...)
	badV7[0] ^= 0x01 // breaks TAR checksum
	m, err := identify.Identify(bytes.NewReader(badV7), int64(len(badV7)), "mystery.bin", "")
	if err != nil || m.Kind != identify.KindUnknown {
		t.Fatalf("corrupt V7 TAR matched %+v, want KindUnknown", m)
	}

	decoyEOCD := make([]byte, 128)
	copy(decoyEOCD[len(decoyEOCD)-22:], "PK\x05\x06")
	binary.LittleEndian.PutUint16(decoyEOCD[len(decoyEOCD)-12:], 1)  // 1 entry
	binary.LittleEndian.PutUint32(decoyEOCD[len(decoyEOCD)-10:], 64) // cdSize=64 (points to zeros, not PK\x01\x02)
	m, err = identify.Identify(bytes.NewReader(decoyEOCD), int64(len(decoyEOCD)), "mystery.bin", "")
	if err != nil || m.Kind != identify.KindUnknown {
		t.Fatalf("decoy EOCD matched %+v, want KindUnknown", m)
	}
}

func TestMultiLayerWrapperDetection(t *testing.T) {
	ustarTar := buildUstarTar("readme.txt", []byte("hello ustar tar"))
	v7Tar := buildV7Tar("old.txt", []byte("hello v7 tar"))
	lhaArc := buildLHA0Store("-lh0-", "DOC.TXT", []byte("hello lha inside wrapper"))

	tarGz := buildGzip(ustarTar)
	v7TarGz := buildGzip(v7Tar)
	lhaGz := buildGzip(lhaArc)
	tarBz2, err := base64.StdEncoding.DecodeString(realTarBz2B64)
	if err != nil {
		t.Fatalf("decode realTarBz2B64: %v", err)
	}
	v7TarZ, err := base64.StdEncoding.DecodeString(realV7TarZB64)
	if err != nil {
		t.Fatalf("decode realV7TarZB64: %v", err)
	}
	macBinLHA := buildMacBinaryII("test.lzh", lhaArc)
	appleSingleLHA := buildAppleSingle(lhaArc)
	uueTarGz := buildUUencode("archive.tar.gz", tarGz)

	type layerExpect struct {
		kind identify.Kind
		id   string
	}
	cases := []struct {
		name   string
		data   []byte
		layers []layerExpect
	}{
		{"GZIP_USTAR_TAR", tarGz, []layerExpect{{identify.KindNative, "gzip"}, {identify.KindNative, "tar"}}},
		{"GZIP_V7_TAR", v7TarGz, []layerExpect{{identify.KindNative, "gzip"}, {identify.KindNative, "tar"}}},
		{"GZIP_Native_LHA", lhaGz, []layerExpect{{identify.KindNative, "gzip"}, {identify.KindNative, "lhark"}}},
		{"BZIP2_USTAR_TAR", tarBz2, []layerExpect{{identify.KindNative, "bzip2"}, {identify.KindNative, "tar"}}},
		{"CompressZ_V7_TAR", v7TarZ, []layerExpect{{identify.KindNative, "compress"}, {identify.KindNative, "tar"}}},
		{"MacBinary_Native_LHA", macBinLHA, []layerExpect{{identify.KindNative, "macbinary"}, {identify.KindNative, "lhark"}}},
		{"AppleSingle_Native_LHA", appleSingleLHA, []layerExpect{{identify.KindNative, "applesingle"}, {identify.KindNative, "lhark"}}},
		{"UUE_GZIP_TAR_3Layers", uueTarGz, []layerExpect{
			{identify.KindNative, "uue"},
			{identify.KindNative, "gzip"},
			{identify.KindNative, "tar"},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := identify.Identify(bytes.NewReader(tc.data), int64(len(tc.data)), "mystery.bin", "")
			if err != nil {
				t.Fatalf("Identify error: %v", err)
			}
			cur := &m
			for i, want := range tc.layers {
				if cur == nil {
					t.Fatalf("layer %d missing: got chain %q", i, m.ChainNames())
				}
				if cur.Kind != want.kind || cur.ID != want.id {
					t.Fatalf("layer %d = {Kind:%s ID:%s}, want {Kind:%s ID:%s} (chain=%q)",
						i, cur.Kind, cur.ID, want.kind, want.id, m.ChainNames())
				}
				cur = cur.Inner
			}
			if cur != nil {
				t.Fatalf("unexpected extra inner layer %+v (chain=%q)", *cur, m.ChainNames())
			}
		})
	}

	// Negative control: plain text inside gzip must NOT hallucinate an inner archive.
	plainGz := buildGzip([]byte("Just a plain README text file with no archive inside.\n"))
	m, err := identify.Identify(bytes.NewReader(plainGz), int64(len(plainGz)), "mystery.bin", "")
	if err != nil || m.Kind != identify.KindNative || m.ID != "gzip" || m.Inner != nil {
		t.Fatalf("plainGz = %+v (inner=%+v), want native/gzip with nil Inner", m, m.Inner)
	}

	// Safety bound: 10 MiB zero-filled gzip bomb must stay bounded & fast (< 500ms) with nil Inner.
	bombGz := buildGzip(make([]byte, 10*1024*1024))
	start := time.Now()
	m, err = identify.Identify(bytes.NewReader(bombGz), int64(len(bombGz)), "bomb.bin", "")
	if err != nil || m.Kind != identify.KindNative || m.ID != "gzip" || m.Inner != nil {
		t.Fatalf("bombGz = %+v (inner=%+v), want native/gzip with nil Inner", m, m.Inner)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("bombGz took %v, expected bounded peek < 500ms", elapsed)
	}
}

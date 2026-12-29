package identify_test

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"testing"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildLHA0Store(method, name string, payload []byte) []byte {
	var hdr bytes.Buffer
	hdr.WriteString(method)
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(len(payload)))
	hdr.Write([]byte{0x00, 0x60, 0x54, 0x21}) // DOS time/date
	hdr.WriteByte(0x20)                       // attr
	hdr.WriteByte(0x00)                       // level 0
	hdr.WriteByte(byte(len(name)))
	hdr.WriteString(name)
	_ = binary.Write(&hdr, binary.LittleEndian, crc16.ChecksumARC(payload))

	hb := hdr.Bytes()
	var sum byte
	for _, b := range hb {
		sum += b
	}
	var out bytes.Buffer
	out.WriteByte(byte(len(hb)))
	out.WriteByte(sum)
	out.Write(hb)
	out.Write(payload)
	out.WriteByte(0)
	return out.Bytes()
}

func buildMinimalPE(rdata []byte) []byte {
	// 128B DOS stub + 24B PE header + 0 opt header + 40B section table => section raw data starts at 0x200.
	const peOff = 0x80
	const rawPtr = 0x200
	rawSize := ((len(rdata) + 511) / 512) * 512
	if rawSize == 0 {
		rawSize = 512
	}
	pe := make([]byte, rawPtr+rawSize)
	pe[0], pe[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(pe[60:64], peOff)
	copy(pe[peOff:peOff+4], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[peOff+6:peOff+8], 1)   // 1 section
	binary.LittleEndian.PutUint16(pe[peOff+20:peOff+22], 0) // optHeaderSize = 0
	secOff := peOff + 24
	copy(pe[secOff:secOff+8], ".rdata\x00\x00")
	binary.LittleEndian.PutUint32(pe[secOff+16:secOff+20], uint32(rawSize))
	binary.LittleEndian.PutUint32(pe[secOff+20:secOff+24], rawPtr)
	copy(pe[rawPtr:], rdata)
	return pe
}

func buildMinimalNE(segData []byte) []byte {
	// MZ header pointing to NE at 0x80; 1 segment at sector 1 (shift 9 => offset 0x200).
	const neOff = 0x80
	const segPtr = 0x200
	ne := make([]byte, segPtr+len(segData))
	ne[0], ne[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(ne[60:64], neOff)
	ne[neOff], ne[neOff+1] = 'N', 'E'
	binary.LittleEndian.PutUint16(ne[neOff+28:neOff+30], 1)  // segCount = 1
	binary.LittleEndian.PutUint16(ne[neOff+34:neOff+36], 64) // segTabRel = 64
	binary.LittleEndian.PutUint16(ne[neOff+50:neOff+52], 9)  // alignShift = 9 (512B)
	segEnt := neOff + 64
	binary.LittleEndian.PutUint16(ne[segEnt:segEnt+2], 1)                 // sector 1 => 0x200
	binary.LittleEndian.PutUint16(ne[segEnt+2:segEnt+4], uint16(len(segData)))
	copy(ne[segPtr:], segData)
	return ne
}

func buildALZStore(name string, payload []byte) []byte {
	var out bytes.Buffer
	out.Write([]byte{'A', 'L', 'Z', 0x01, 0x0a, 0x00, 0x00, 0x00})
	out.Write([]byte{'B', 'L', 'Z', 0x01})
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(name)))
	out.WriteByte(0x20)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x28416000))
	out.Write([]byte{0x40, 0x00, 0x00, 0x00}) // 4-byte sizes, Store
	_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(payload))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
	out.WriteString(name)
	out.Write(payload)
	out.Write([]byte{'C', 'L', 'Z', 0x01, 'C', 'L', 'Z', 0x02})
	return out.Bytes()
}

func buildSQXStore(name string, payload []byte) []byte {
	sqxCRC16 := func(parts ...[]byte) uint16 {
		var c uint32
		for _, p := range parts {
			c = crc32.Update(c, crc32.IEEETable, p)
		}
		return uint16((^c) & 0xFFFF)
	}
	var out bytes.Buffer
	// 25-byte SQX main header: crc16(2), 'R'(1), flags(2), size=25(2), "-sqx-"(5), ver(1), reserved(12)
	var mainHdr [25]byte
	mainHdr[2] = 'R'
	binary.LittleEndian.PutUint16(mainHdr[5:7], 25)
	copy(mainHdr[7:12], "-sqx-")
	mainHdr[12] = 20
	binary.LittleEndian.PutUint16(mainHdr[0:2], sqxCRC16(mainHdr[2:]))
	out.Write(mainHdr[:])

	// File record ('D') with Store method (0)
	var body bytes.Buffer
	body.Write([]byte{0, 0, 0, 0, 20, 0}) // filter, res, exVer=20, method=0
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], crc32.Update(0, crc32.IEEETable, payload))
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 0x20) // attr
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 0x28416000) // ts
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(len(payload))) // packed
	body.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(len(payload))) // unpacked
	body.Write(u32[:])
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(len(name)))
	body.Write(u16[:])
	body.WriteString(name)

	var stub [7]byte
	stub[2] = 'D'
	binary.LittleEndian.PutUint16(stub[5:7], uint16(7+body.Len()))
	binary.LittleEndian.PutUint16(stub[0:2], sqxCRC16(stub[2:], body.Bytes()))
	out.Write(stub[:])
	out.Write(body.Bytes())
	out.Write(payload)

	// End record ('X')
	var endStub [7]byte
	endStub[2] = 'X'
	binary.LittleEndian.PutUint16(endStub[5:7], 7)
	binary.LittleEndian.PutUint16(endStub[0:2], sqxCRC16(endStub[2:]))
	out.Write(endStub[:])
	return out.Bytes()
}

func TestSFXScannerAllStubTypes(t *testing.T) {
	lhaArc := buildLHA0Store("-lh0-", "HELLO.TXT", []byte("hello from sfx"))
	lzsArc := buildLHA0Store("-lz4-", "LARC.TXT", []byte("larc sfx body"))
	pmaArc := buildLHA0Store("-pm0-", "PMARC.TXT", []byte("pmarc sfx body"))
	alzArc := buildALZStore("ALZ.TXT", []byte("alz sfx body"))
	sqxArc := buildSQXStore("SQX.TXT", []byte("sqx sfx body"))

	// 1. Win32 PE with decoy "-lhd-" in .rdata AND 512B "DECLHA3" config block before LHA payload.
	peDecoy := append([]byte("decoy string -lhd- and -lh5- in rdata"), make([]byte, 128)...)
	peStub := buildMinimalPE(peDecoy)
	cfgBlock := make([]byte, 512)
	copy(cfgBlock, "DECLHA3\x00")
	peSFX := append(append(append([]byte(nil), peStub...), cfgBlock...), lhaArc...)

	// 1b. Win32 PE SQX SFX with 3 KiB post-section stub config block (matches real sqc.exe layout).
	sqxCfg := make([]byte, 3462)
	peSQXSFX := append(append(append([]byte(nil), peStub...), sqxCfg...), sqxArc...)

	// 2. Win16 NE SFX
	neSFX := append(buildMinimalNE(make([]byte, 256)), lhaArc...)

	// 3. DOS .COM SFX (0xEB short jump) with LArc -lz4-
	comStub := make([]byte, 128)
	comStub[0], comStub[1] = 0xEB, 0x1C
	comSFX := append(comStub, lzsArc...)

	// 4. PMarc .COM SFX (-pms- header at offset 2)
	pmsStub := make([]byte, 128)
	pmsStub[0], pmsStub[1] = 0x18, 0x79
	copy(pmsStub[2:7], "-pms-")
	pmsSFX := append(pmsStub, pmaArc...)

	// 5. Amiga Hunk (.run) with an embedded help archive BEFORE the real user archive (verifies trailing ranking).
	amigaStub := make([]byte, 128)
	copy(amigaStub[:4], []byte{0x00, 0x00, 0x03, 0xF3})
	helpArc := buildLHA0Store("-lh0-", "SFXUsage.txt", []byte("usage help text"))
	amigaSFX := append(append(append([]byte(nil), amigaStub...), helpArc...), lhaArc...)

	// 6. Atari ST GEMDOS (.tos) with trailing stub code AFTER the archive.
	atariStub := make([]byte, 60)
	atariStub[0], atariStub[1] = 0x60, 0x1A
	atariSFX := append(append(append([]byte(nil), atariStub...), lhaArc...), make([]byte, 2048)...)

	// 7. Sharp X68000 Human68k (.x)
	x68kStub := make([]byte, 96)
	x68kStub[0], x68kStub[1] = 'H', 'U'
	x68kSFX := append(x68kStub, lhaArc...)

	// 8. ELF SFX carrying a non-LHA native format (ALZ)
	elfStub := make([]byte, 256)
	copy(elfStub[:4], []byte{0x7F, 'E', 'L', 'F'})
	elfSFX := append(elfStub, alzArc...)

	cases := []struct {
		name      string
		data      []byte
		wantID    string
		wantFile  string
		wantBytes string
	}{
		{"Win32_PE_ConfigHeader_Decoy", peSFX, "lhark", "HELLO.TXT", "hello from sfx"},
		{"Win32_PE_SQX_ConfigHeader", peSQXSFX, "sqx", "SQX.TXT", "sqx sfx body"},
		{"Win16_NE", neSFX, "lhark", "HELLO.TXT", "hello from sfx"},
		{"DOS_COM_LZS", comSFX, "lzs", "LARC.TXT", "larc sfx body"},
		{"PMarc_COM_PMS", pmsSFX, "pma", "PMARC.TXT", "pmarc sfx body"},
		{"Amiga_Hunk_PicksRealPayloadOverHelp", amigaSFX, "lhark", "HELLO.TXT", "hello from sfx"},
		{"Atari_TOS_WithTrailingStub", atariSFX, "lhark", "HELLO.TXT", "hello from sfx"},
		{"X68k_Human68k", x68kSFX, "lhark", "HELLO.TXT", "hello from sfx"},
		{"ELF_ALZ_NativeSFX", elfSFX, "alz", "ALZ.TXT", "alz sfx body"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(tc.data)
			m, err := identify.Identify(r, int64(len(tc.data)), "mystery.bin", "")
			if err != nil {
				t.Fatalf("Identify error: %v", err)
			}
			if m.Kind != identify.KindNative || m.ID != tc.wantID || m.DataOffset <= 0 {
				t.Fatalf("Identify = {Kind:%s ID:%s Source:%s Off:%d}, want native/%s with DataOffset>0",
					m.Kind, m.ID, m.Source, m.DataOffset, tc.wantID)
			}
			subSize := int64(len(tc.data)) - m.DataOffset
			sr := bytes.NewReader(tc.data[m.DataOffset:])
			ents, err := m.Format.List(sr, subSize, format.ExtractOptions{})
			if err != nil || len(ents) != 1 || ents[0].Name != tc.wantFile {
				t.Fatalf("List at offset %d = (%+v, %v), want [%s]", m.DataOffset, ents, err, tc.wantFile)
			}
		})
	}

	// Verify -f/--format override also finds SFX offsets.
	m, err := identify.Identify(bytes.NewReader(comSFX), int64(len(comSFX)), "mystery.bin", "lzs")
	if err != nil || m.Kind != identify.KindNative || m.ID != "lzs" || m.DataOffset != 128 {
		t.Fatalf("override Identify(comSFX, lzs) = (%+v, %v), want DataOffset=128", m, err)
	}
}

func TestSFXScannerSystemPackagesAndNoFalsePositives(t *testing.T) {
	// 1a. PE ZIP SFX with 64-byte config header before a real ZIP archive -> native/zip (now natively supported!).
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("a.txt")
	_, _ = w.Write([]byte("zip sfx payload"))
	_ = zw.Close()

	peZipSFX := append(append(buildMinimalPE([]byte("plain stub")), make([]byte, 64)...), zb.Bytes()...)
	m, err := identify.Identify(bytes.NewReader(peZipSFX), int64(len(peZipSFX)), "setup.exe", "")
	if err != nil || m.Kind != identify.KindNative || m.ID != "zip" {
		t.Fatalf("Identify(PE ZIP SFX) = (%+v, %v), want native/zip", m, err)
	}

	// 1b. PE 7-Zip SFX with 64-byte config header before a valid 7z header -> system/7z.
	var hdr7z [48]byte
	copy(hdr7z[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c})
	hdr7z[6] = 0 // major version 0
	binary.LittleEndian.PutUint64(hdr7z[12:20], 0)
	binary.LittleEndian.PutUint64(hdr7z[20:28], 16)
	pe7zSFX := append(append(buildMinimalPE([]byte("plain stub")), make([]byte, 64)...), hdr7z[:]...)
	m, err = identify.Identify(bytes.NewReader(pe7zSFX), int64(len(pe7zSFX)), "setup.exe", "")
	if err != nil || m.Kind != identify.KindSystemPackage || m.ID != "7z" || m.DataOffset <= 0 {
		t.Fatalf("Identify(PE 7z SFX) = (%+v, %v), want system/7z", m, err)
	}

	// 2. Negative false-positive test: plain PE binary embedding ALL archive magics in .rdata.
	var rdata bytes.Buffer
	rdata.WriteString("-lh0- -lh5- -lhd- -lz5- -pm2- **ACE** -sqx- HLSQZ1 IMP\n UHA\x06 ASD01\x1a ")
	rdata.Write([]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04})
	rdata.Write([]byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00})
	rdata.Write([]byte("MSCF\x00\x00\x00\x00PK\x03\x04PK\x05\x06"))
	plainPE := buildMinimalPE(rdata.Bytes())
	m, err = identify.Identify(bytes.NewReader(plainPE), int64(len(plainPE)), "tool.exe", "")
	if err != nil {
		t.Fatalf("Identify(plainPE) error: %v", err)
	}
	if m.Kind != identify.KindUnknown {
		t.Fatalf("plain PE with decoy magics falsely matched %+v, want KindUnknown", m)
	}

	// 3. Negative test: DOS MZ executable with 0x1A CP/M EOF padding overlay (like LZWCOM.EXE)
	// must NOT false-positive as idarc PAK/ARC.
	dosPad := make([]byte, 512+112)
	dosPad[0], dosPad[1] = 'M', 'Z'
	binary.LittleEndian.PutUint16(dosPad[2:4], 0) // lastPageSize = 0
	binary.LittleEndian.PutUint16(dosPad[4:6], 1) // 1 page = 512B
	for i := 512; i < len(dosPad); i++ {
		dosPad[i] = 0x1A
	}
	m, err = identify.Identify(bytes.NewReader(dosPad), int64(len(dosPad)), "tool.exe", "")
	if err != nil {
		t.Fatalf("Identify(dosPad) error: %v", err)
	}
	if m.Kind != identify.KindUnknown {
		t.Fatalf("DOS MZ with 0x1A padding overlay falsely matched %+v, want KindUnknown", m)
	}

	// 4. Negative test: non-executable random/text data containing a valid LHA archive at offset 128
	// must NOT trigger SFX scanning.
	nonExec := append(bytes.Repeat([]byte("PLAIN TEXT "), 12), buildLHA0Store("-lh0-", "A.TXT", []byte("abc"))...)
	m, err = identify.Identify(bytes.NewReader(nonExec), int64(len(nonExec)), "notes.txt", "")
	if err != nil {
		t.Fatalf("Identify(nonExec) error: %v", err)
	}
	if m.Kind != identify.KindUnknown {
		t.Fatalf("non-executable file with embedded LHA falsely matched %+v, want KindUnknown", m)
	}

	// 5. Negative test: PE executable with raw bzip2 stream at overlay (e.g. DeployMaster installer)
	// must NOT falsely match as a standalone raw bzip2 SFX.
	bzRaw, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWZUzeJIAAATdgAAQYAAQADDANiTAMCAAMU0yMTExCgaYnqZHqXlEHXZ3ZMgGfG1Cqn4u5IpwoSEqZvEk")
	if err != nil {
		t.Fatal(err)
	}
	peBZ2 := append(buildMinimalPE([]byte("installer stub")), append(bzRaw, []byte("TRAILING_INSTALLER_DATA")...)...)
	m, err = identify.Identify(bytes.NewReader(peBZ2), int64(len(peBZ2)), "setup.exe", "")
	if err != nil {
		t.Fatalf("Identify(peBZ2) error: %v", err)
	}
	if m.Kind == identify.KindNative {
		t.Fatalf("PE with raw bzip2 overlay falsely matched native %+v", m)
	}
}

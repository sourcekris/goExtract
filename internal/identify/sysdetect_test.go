package identify_test

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/identify"
)

func TestSystemFormatDetection(t *testing.T) {
	// 1. Offset-0 common system magics.
	magicCases := []struct {
		name   string
		data   []byte
		wantID string
	}{
		{"mozlz4", append([]byte("mozLz40\x00"), make([]byte, 32)...), "mozlz4"},
		{"lz4_legacy", append([]byte{0x02, 0x21, 0x4c, 0x18}, make([]byte, 32)...), "lz4"},
		{"snappy_framed", append([]byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}, make([]byte, 32)...), "snappy"},
		{"chm_v3", append([]byte("ITSF\x03\x00\x00\x00"), make([]byte, 32)...), "chm"},
		{"iscab", append([]byte("ISc(\x01\x52\x00\x01"), make([]byte, 32)...), "iscab"},
		{"zpaq_v1", append([]byte("zPQ\x01\x01\xc4"), make([]byte, 32)...), "zpaq"},
		{"par2", append([]byte("PAR2\x00PKT"), make([]byte, 32)...), "par2"},
		{"vhdx", append([]byte("vhdxfile"), make([]byte, 32)...), "vhdx"},
	}
	for _, tc := range magicCases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := identify.Identify(bytes.NewReader(tc.data), int64(len(tc.data)), "mystery.bin", "")
			if err != nil {
				t.Fatalf("Identify error: %v", err)
			}
			if m.Kind != identify.KindSystemPackage || m.ID != tc.wantID {
				t.Fatalf("got kind=%q id=%q, want system/%s", m.Kind, m.ID, tc.wantID)
			}
		})
	}

	// 2. CramFS (LE at offset 0 and BE at offset 512).
	cram := make([]byte, 64)
	binary.LittleEndian.PutUint32(cram[0:4], 0x28cd3d45)
	copy(cram[16:32], "Compressed ROMFS")
	assertSystemID(t, "cramfs_le", cram, "cramfs")

	cram512 := make([]byte, 576)
	binary.BigEndian.PutUint32(cram512[512:516], 0x28cd3d45)
	copy(cram512[528:544], "Compressed ROMFS")
	assertSystemID(t, "cramfs_be_512", cram512, "cramfs")

	// 3. ROMFS.
	romfs := make([]byte, 64)
	copy(romfs[0:8], "-rom1fs-")
	binary.BigEndian.PutUint32(romfs[8:12], 64)
	assertSystemID(t, "romfs", romfs, "romfs")

	// 4. VMDK (sparse binary & text descriptor), QCOW2, VDI, DMG at offset 0.
	vmdk := make([]byte, 64)
	copy(vmdk[0:4], "KDMV")
	binary.LittleEndian.PutUint32(vmdk[4:8], 1)
	assertSystemID(t, "vmdk_sparse", vmdk, "vmdk")

	vmdkDesc := []byte("# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n")
	assertSystemID(t, "vmdk_desc", vmdkDesc, "vmdk")

	qcow := make([]byte, 64)
	copy(qcow[0:4], []byte{'Q', 'F', 'I', 0xfb})
	binary.BigEndian.PutUint32(qcow[4:8], 2)
	assertSystemID(t, "qcow2", qcow, "qcow")

	vdi := make([]byte, 128)
	binary.LittleEndian.PutUint32(vdi[64:68], 0xBEDA107F)
	binary.LittleEndian.PutUint32(vdi[68:72], 0x00010001)
	assertSystemID(t, "vdi", vdi, "vdi")

	dmg0 := make([]byte, 512)
	copy(dmg0[0:4], "koly")
	binary.BigEndian.PutUint32(dmg0[4:8], 4)
	binary.BigEndian.PutUint32(dmg0[8:12], 512)
	assertSystemID(t, "dmg_offset0", dmg0, "dmg")

	// 5. JFFS2 (valid CRC vs corrupted CRC).
	jffs := make([]byte, 64)
	binary.LittleEndian.PutUint16(jffs[0:2], 0x1985)
	binary.LittleEndian.PutUint16(jffs[2:4], 0xE001)
	binary.LittleEndian.PutUint32(jffs[4:8], 43)
	binary.LittleEndian.PutUint32(jffs[8:12], ^crc32.Update(0xffffffff, crc32.IEEETable, jffs[:8]))
	assertSystemID(t, "jffs2_valid", jffs, "jffs2")

	badJffs := append([]byte(nil), jffs...)
	badJffs[8] ^= 0x01
	assertUnknown(t, "jffs2_bad_crc", badJffs)

	// 6. ext2/3/4 and UFS1.
	extfs := make([]byte, 2048)
	binary.LittleEndian.PutUint32(extfs[1024:1028], 1024)  // inodes
	binary.LittleEndian.PutUint32(extfs[1028:1032], 4096)  // blocks
	binary.LittleEndian.PutUint32(extfs[1048:1052], 0)     // log_block_size
	binary.LittleEndian.PutUint32(extfs[1056:1060], 8192)  // blocks_per_group
	binary.LittleEndian.PutUint32(extfs[1064:1068], 1024)  // inodes_per_group
	binary.LittleEndian.PutUint16(extfs[1080:1082], 0xEF53)
	assertSystemID(t, "extfs", extfs, "extfs")

	ufs := make([]byte, 16384)
	binary.LittleEndian.PutUint32(ufs[8192+48:8192+52], 8192)
	binary.LittleEndian.PutUint32(ufs[8192+1372:8192+1376], 0x00011954)
	assertSystemID(t, "ufs1", ufs, "ufs")

	// 7. Nero NRG v2 and Alcohol 120% MDF (2448-byte sector stride).
	nrg := make([]byte, 1024)
	copy(nrg[1012:1016], "NER5")
	binary.BigEndian.PutUint64(nrg[1016:1024], 512)
	assertSystemID(t, "nrg_v2", nrg, "nrg")

	mdf := make([]byte, 17*2448)
	sec16 := 16 * 2448
	copy(mdf[sec16:sec16+12], []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00})
	mdf[sec16+16] = 1
	copy(mdf[sec16+17:sec16+22], "CD001")
	mdf[sec16+22] = 1
	assertSystemID(t, "mdf_2448", mdf, "mdf")

	// 8. MSI vs non-MSI OLE2 Compound File (must NOT false-positive on Word/Excel).
	buildOLE := func(clsid0 byte) []byte {
		buf := make([]byte, 1024)
		copy(buf[0:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1})
		binary.LittleEndian.PutUint16(buf[30:32], 9) // 512-byte sectors
		binary.LittleEndian.PutUint32(buf[48:52], 0) // dir at sector 0 -> offset 512
		buf[512+66] = 5                              // Root Storage Entry
		buf[512+80] = clsid0
		copy(buf[512+81:512+96], []byte{0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46})
		return buf
	}
	assertSystemID(t, "msi", buildOLE(0x84), "msi")
	assertSystemID(t, "msp", buildOLE(0x86), "msi")
	assertUnknown(t, "non_msi_ole2", buildOLE(0x11))

	// 9. Unix shar.
	shar := []byte("#!/bin/sh\n# This is a shell archive. Remove anything before this line.\n")
	assertSystemID(t, "shar", shar, "shar")

	// 10. Inno Setup (standalone zlb\x1a + PE overlay), NSIS PE SFX, ARJ PE SFX, and PE .rsrc CAB.
	innoStream := append([]byte{'z', 'l', 'b', 0x1a, 0x78, 0xda}, make([]byte, 32)...)
	assertSystemID(t, "innosetup_standalone", innoStream, "innosetup")

	peInno := append(buildMinimalPE([]byte("stub")), innoStream...)
	assertSystemID(t, "innosetup_pe", peInno, "innosetup")

	nsisPayload := make([]byte, 64)
	copy(nsisPayload[4:20], []byte{0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'})
	binary.LittleEndian.PutUint32(nsisPayload[20:24], 32)
	binary.LittleEndian.PutUint32(nsisPayload[24:28], 64)
	peNSIS := append(buildMinimalPE([]byte("stub")), nsisPayload...)
	assertSystemID(t, "nsis_pe", peNSIS, "nsis")

	// ARJ SFX (inside PE overlay past 16B config header so scanSystemSFX handles it).
	arjHdr := make([]byte, 34)
	arjHdr[0] = 30
	var arj bytes.Buffer
	arj.Write([]byte{0x60, 0xea})
	_ = binary.Write(&arj, binary.LittleEndian, uint16(len(arjHdr)))
	arj.Write(arjHdr)
	_ = binary.Write(&arj, binary.LittleEndian, crc32.ChecksumIEEE(arjHdr))
	peARJ := append(buildMinimalPE([]byte("stub")), make([]byte, 16)...)
	peARJ = append(peARJ, arj.Bytes()...)
	assertSystemID(t, "arj_pe_sfx", peARJ, "arj")

	// PE .rsrc embedded CAB (IExpress).
	cab := make([]byte, 64)
	copy(cab[0:8], "MSCF\x00\x00\x00\x00")
	binary.LittleEndian.PutUint32(cab[8:12], 64)
	binary.LittleEndian.PutUint32(cab[16:20], 44)
	cab[24], cab[25] = 3, 1
	binary.LittleEndian.PutUint16(cab[26:28], 1)
	binary.LittleEndian.PutUint16(cab[28:30], 1)
	peRsrcCAB := buildMinimalPE(cab)
	// Rename section from .rdata to .rsrc.
	copy(peRsrcCAB[0x80+24:0x80+24+8], ".rsrc\x00\x00\x00")
	assertSystemID(t, "cab_pe_rsrc", peRsrcCAB, "cab")
}

func assertSystemID(t *testing.T, name string, data []byte, wantID string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		m, err := identify.Identify(bytes.NewReader(data), int64(len(data)), "mystery.bin", "")
		if err != nil {
			t.Fatalf("Identify error: %v", err)
		}
		if m.Kind != identify.KindSystemPackage || m.ID != wantID {
			t.Fatalf("got kind=%q id=%q source=%q, want system/%s", m.Kind, m.ID, m.Source, wantID)
		}
	})
}

func assertUnknown(t *testing.T, name string, data []byte) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		m, err := identify.Identify(bytes.NewReader(data), int64(len(data)), "mystery.bin", "")
		if err != nil {
			t.Fatalf("Identify error: %v", err)
		}
		if m.Kind != identify.KindUnknown {
			t.Fatalf("got kind=%q id=%q, want unknown", m.Kind, m.ID)
		}
	})
}

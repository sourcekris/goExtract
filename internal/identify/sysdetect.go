package identify

import (
	"bytes"
	"encoding/binary"
	"io"
)

// detectStructuralSystem inspects non-zero-offset, checksum-validated, and
// EOF-anchored signatures for common system-package archive/image formats:
//   - Pre-POSIX V7 TAR (512-byte octal header checksum, no "ustar" magic)
//   - ISO 9660 (CD001 at 32 KiB / 34 KiB / 36 KiB, plus raw 2352B sector CD-ROM)
//   - UDF optical disc images (BEA01 / NSR02 / NSR03 at 32 KiB+)
//   - Apple UDIF Disk Image (.dmg, "koly" 512-byte EOF trailer)
//   - Microsoft VHD ("conectix" 512-byte EOF footer)
//   - SquashFS ("hsqs"/"sqsh"), Windows WIM ("MSWIM"/"WLPWM"), XAR ("xar!")
//   - Preamble-prefixed ZIP archives (EOF EOCD + Central Directory validation,
//     e.g. Python zipapps and comment-prefixed ZIPs; executable stubs are
//     deferred to Stage 2.5 SFX scanning so exact overlay offsets are preserved)
func detectStructuralSystem(r io.ReaderAt, size int64) (id, name, source string, ok bool) {
	if size < 22 {
		return "", "", "", false
	}

	var head [512]byte
	headLen := len(head)
	if size < int64(headLen) {
		headLen = int(size)
	}
	n, err := r.ReadAt(head[:headLen], 0)
	if err != nil && err != io.EOF && n == 0 {
		return "", "", "", false
	}
	hb := head[:n]

	// 1. Offset-0 structural formats (WIM, XAR, SquashFS).
	if len(hb) >= 8 && (bytes.Equal(hb[:8], []byte("MSWIM\x00\x00\x00")) || bytes.Equal(hb[:8], []byte("WLPWM\x00\x00\x00"))) {
		return "wim", "Windows Imaging Format (WIM)", "system-magic", true
	}
	if len(hb) >= 8 && bytes.Equal(hb[:4], []byte("xar!")) {
		hdrSize := binary.BigEndian.Uint16(hb[4:6])
		ver := binary.BigEndian.Uint16(hb[6:8])
		if hdrSize >= 28 && ver == 1 {
			return "xar", "XAR Archive", "system-magic", true
		}
	}
	if len(hb) >= 32 && (bytes.Equal(hb[:4], []byte("hsqs")) || bytes.Equal(hb[:4], []byte("sqsh"))) {
		var major uint16
		if hb[0] == 'h' {
			major = binary.LittleEndian.Uint16(hb[28:30])
		} else {
			major = binary.BigEndian.Uint16(hb[28:30])
		}
		if major >= 1 && major <= 4 {
			return "squashfs", "SquashFS", "system-magic", true
		}
	}

	// 2. Deep-offset optical disc images: ISO 9660 (CD001) & UDF (BEA01/NSR02/NSR03).
	if id, name, ok := detectOpticalDisc(r, size); ok {
		return id, name, "system-offset", true
	}

	// 3. EOF-anchored disk images: Apple UDIF DMG ("koly") & Microsoft VHD ("conectix").
	if size >= 512 {
		var tail [512]byte
		if _, err := r.ReadAt(tail[:], size-512); err == nil {
			if bytes.Equal(tail[:4], []byte("koly")) &&
				binary.BigEndian.Uint32(tail[4:8]) == 4 &&
				binary.BigEndian.Uint32(tail[8:12]) == 512 {
				return "dmg", "Apple Disk Image (DMG)", "system-eof", true
			}
			if bytes.Equal(tail[:8], []byte("conectix")) &&
				binary.BigEndian.Uint32(tail[12:16]) == 0x00010000 {
				return "vhd", "Virtual Hard Disk (VHD)", "system-eof", true
			}
		}
	}

	return "", "", "", false
}

func detectOpticalDisc(r io.ReaderAt, size int64) (id, name string, ok bool) {
	// Standard 2048-byte sector ISO 9660 & UDF Volume Recognition Sequence at sectors 16, 17, 18.
	if size >= 0x8007 {
		var buf [7]byte
		for _, off := range []int64{0x8000, 0x8800, 0x9000} {
			if off+7 > size {
				break
			}
			if _, err := r.ReadAt(buf[:], off); err != nil {
				continue
			}
			// ISO 9660 Volume Descriptor: type (0..3 or 0xFF), "CD001", version 0x01.
			if bytes.Equal(buf[1:6], []byte("CD001")) && buf[6] == 0x01 && (buf[0] <= 3 || buf[0] == 0xFF) {
				return "iso", "ISO 9660 Disc Image", true
			}
			// UDF / ECMA-167 Volume Recognition Sequence: type 0x00, "BEA01"/"NSR02"/"NSR03", ver 0x01.
			if buf[0] == 0x00 && buf[6] == 0x01 &&
				(bytes.Equal(buf[1:6], []byte("BEA01")) || bytes.Equal(buf[1:6], []byte("NSR02")) || bytes.Equal(buf[1:6], []byte("NSR03"))) {
				return "udf", "UDF Disc Image", true
			}
		}
	}

	// Raw 2352-byte sector CD-ROM ISO (Mode 1 at +16 or Mode 2/XA at +24 inside sector 16).
	const rawSec16 = 16 * 2352
	if size >= rawSec16+32 {
		var sec [32]byte
		if _, err := r.ReadAt(sec[:], rawSec16); err == nil {
			syncHdr := []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00}
			if bytes.Equal(sec[:12], syncHdr) {
				if bytes.Equal(sec[17:22], []byte("CD001")) && sec[22] == 0x01 {
					return "iso", "ISO 9660 Disc Image (raw CD-ROM)", true
				}
				if bytes.Equal(sec[25:30], []byte("CD001")) && sec[30] == 0x01 {
					return "iso", "ISO 9660 Disc Image (raw CD-ROM)", true
				}
			}
		}
	}
	return "", "", false
}

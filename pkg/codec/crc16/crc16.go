package crc16

var (
	xmodemTable [256]uint16
	arcTable    [256]uint16
	x25Table    [256]uint16
)

func init() {
	// CRC-16/XMODEM (CCITT poly 0x1021, non-reflected, init 0x0000).
	for i := 0; i < 256; i++ {
		crc := uint16(i) << 8
		for b := 0; b < 8; b++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
		xmodemTable[i] = crc
	}

	// CRC-16/ARC (IBM/ANSI poly 0x8005 reflected -> 0xA001, init 0x0000).
	for i := 0; i < 256; i++ {
		crc := uint16(i)
		for b := 0; b < 8; b++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xA001
			} else {
				crc >>= 1
			}
		}
		arcTable[i] = crc
	}

	// CRC-16/IBM-SDLC (X-25 / ISO-HDLC: poly 0x1021 reflected -> 0x8408).
	for i := 0; i < 256; i++ {
		crc := uint16(i)
		for b := 0; b < 8; b++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
		x25Table[i] = crc
	}
}

// UpdateXMODEM updates a CRC-16/XMODEM (CCITT poly 0x1021, init 0x0000,
// non-reflected) checksum — used by CP/M LBR (CRCSUBS) and XMODEM tools.
func UpdateXMODEM(crc uint16, data []byte) uint16 {
	for _, b := range data {
		crc = (crc << 8) ^ xmodemTable[byte(crc>>8)^b]
	}
	return crc
}

// ChecksumXMODEM returns the CRC-16/XMODEM checksum of data.
func ChecksumXMODEM(data []byte) uint16 {
	return UpdateXMODEM(0, data)
}

// ChecksumIBM3740 returns the CRC-16/IBM3740 (CCITT-FALSE: poly 0x1021,
// non-reflected, init 0xFFFF, no final XOR) checksum of data — used by
// Apple II NuFX/ShrinkIt v2/v3 data and resource threads.
func ChecksumIBM3740(data []byte) uint16 {
	return UpdateXMODEM(0xFFFF, data)
}

// UpdateARC updates a CRC-16/ARC (IBM/ANSI poly 0x8005 reflected 0xA001,
// init 0x0000) checksum — used by ARC, LHA/LZH/LArc, ZOO, DWC, MDCD, and Crunch.
func UpdateARC(crc uint16, data []byte) uint16 {
	for _, b := range data {
		crc = (crc >> 8) ^ arcTable[byte(crc)^b]
	}
	return crc
}

// ChecksumARC returns the CRC-16/ARC (IBM/ANSI) checksum of data.
func ChecksumARC(data []byte) uint16 {
	return UpdateARC(0, data)
}

// UpdateX25 updates a CRC-16/IBM-SDLC (X-25 / ISO-HDLC: poly 0x1021 reflected
// 0x8408, init 0xFFFF, xorout 0xFFFF) checksum; pass the un-inverted running
// state (starting from 0xFFFF) and XOR the result with 0xFFFF at the end.
func UpdateX25(crc uint16, data []byte) uint16 {
	for _, b := range data {
		crc = (crc >> 8) ^ x25Table[byte(crc)^b]
	}
	return crc
}

// ChecksumX25 returns the CRC-16/IBM-SDLC (X-25) checksum of data, used by
// Haruhiko Okumura's ar001 archive format.
func ChecksumX25(data []byte) uint16 {
	return UpdateX25(0xFFFF, data) ^ 0xFFFF
}

// Sum16 returns the 16-bit unsigned byte sum of data (mod 65536),
// used by CP/M Squeeze and early DOS utilities.
func Sum16(data []byte) uint16 {
	var sum uint16
	for _, b := range data {
		sum += uint16(b)
	}
	return sum
}

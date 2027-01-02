// Package rnc implements the Rob Northen Compression (Pro-Pack) Method 0
// (Store), Method 1 (old & new Huffman+LZ77), and Method 2 (old & new)
// decompressors with CRC-16/ARC verification.
package rnc

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
)

// Version identifies the RNC stream method and era.
type Version int

const (
	VersionStore Version = iota // RNC\x00 (8-byte header, used inside RNCA)
	Version1Old
	Version1New
	Version2Old
	Version2New
)

func (v Version) String() string {
	switch v {
	case VersionStore:
		return "RNC0-Store"
	case Version1Old:
		return "RNC1-Old"
	case Version1New:
		return "RNC1"
	case Version2Old:
		return "RNC2-Old"
	case Version2New:
		return "RNC2"
	default:
		return "RNC"
	}
}

// Header describes a parsed RNC compressed block.
type Header struct {
	Version    Version
	HeaderSize int
	RawSize    uint32
	PackedSize uint32
	RawCRC     uint16
	PackedCRC  uint16
	Chunks     uint8
	HasCRC     bool
}

// ParseHeader validates an RNC header at the start of data.
// Set allowStore=true when decoding entries inside an RNCA archive (RNC\x00).
func ParseHeader(data []byte, allowStore bool) (Header, error) {
	if len(data) < 8 {
		return Header{}, fmt.Errorf("rnc: data too short")
	}
	if data[0] == 'R' && data[1] == 'N' && data[2] == 'C' && data[3] == 0 {
		if !allowStore {
			return Header{}, fmt.Errorf("rnc: method 0 store only valid in RNCA")
		}
		rawSize := binary.BigEndian.Uint32(data[4:8])
		if int64(8)+int64(rawSize) > int64(len(data)) {
			return Header{}, fmt.Errorf("rnc: truncated stored entry")
		}
		return Header{
			Version:    VersionStore,
			HeaderSize: 8,
			RawSize:    rawSize,
			PackedSize: rawSize,
		}, nil
	}

	if len(data) < 12 {
		return Header{}, fmt.Errorf("rnc: header too short")
	}
	sig := string(data[0:4])
	if sig != "RNC\x01" && sig != "RNC\x02" && sig != "...\x01" {
		return Header{}, fmt.Errorf("rnc: invalid signature")
	}
	rawSize := binary.BigEndian.Uint32(data[4:8])
	packedSize := binary.BigEndian.Uint32(data[8:12])
	if rawSize == 0 || packedSize == 0 {
		return Header{}, fmt.Errorf("rnc: zero size")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return Header{}, err
	}

	var ver Version
	verifiedPackedCRC := false

	switch sig {
	case "RNC\x01":
		if len(data) <= 18 {
			ver = Version1Old
		} else if int64(packedSize)+11 >= int64(len(data)) {
			return Header{}, fmt.Errorf("rnc: packed size exceeds buffer")
		} else {
			newStart := data[18]
			oldStart := data[packedSize+11]
			if (oldStart & 0x80) == 0 {
				ver = Version1New
			} else if (newStart&3) != 0 || (newStart&0x7c) == 0 {
				ver = Version1Old
			} else if int64(packedSize)+18 <= int64(len(data)) &&
				crc16.ChecksumARC(data[18:18+packedSize]) == binary.BigEndian.Uint16(data[14:16]) {
				ver = Version1New
				verifiedPackedCRC = true
			} else {
				ver = Version1Old
			}
		}
	case "RNC\x02":
		if len(data) <= 18 {
			ver = Version2Old
		} else if int64(packedSize)+10 >= int64(len(data)) {
			return Header{}, fmt.Errorf("rnc: packed size exceeds buffer")
		} else {
			newStart := data[18]
			oldStart := data[packedSize+10]
			if (oldStart & 0x80) == 0 {
				ver = Version2New
			} else if (newStart & 0x30) == 0x30 {
				ver = Version2Old
			} else if int64(packedSize)+18 <= int64(len(data)) &&
				crc16.ChecksumARC(data[18:18+packedSize]) == binary.BigEndian.Uint16(data[14:16]) {
				ver = Version2New
				verifiedPackedCRC = true
			} else {
				ver = Version2Old
			}
		}
	case "...\x01":
		ver = Version1New
	}

	hdrSize := 18
	if ver == Version1Old || ver == Version2Old {
		hdrSize = 12
	}
	if int64(hdrSize)+int64(packedSize) > int64(len(data)) {
		return Header{}, fmt.Errorf("rnc: truncated packed payload")
	}

	h := Header{
		Version:    ver,
		HeaderSize: hdrSize,
		RawSize:    rawSize,
		PackedSize: packedSize,
	}
	if hdrSize == 18 {
		h.RawCRC = binary.BigEndian.Uint16(data[12:14])
		h.PackedCRC = binary.BigEndian.Uint16(data[14:16])
		h.Chunks = data[17]
		h.HasCRC = true
		if !verifiedPackedCRC {
			if got := crc16.ChecksumARC(data[18 : 18+packedSize]); got != h.PackedCRC {
				return Header{}, fmt.Errorf("rnc: packed CRC mismatch (got 0x%04x, want 0x%04x)", got, h.PackedCRC)
			}
		}
	}
	return h, nil
}

// streamCRC16ARC computes CRC-16/ARC over [off, off+length) in bounded 32 KiB chunks.
func streamCRC16ARC(r io.ReaderAt, off, length int64) (uint16, error) {
	var buf [32 * 1024]byte
	var crc uint16
	rem := length
	pos := off
	for rem > 0 {
		n := int64(len(buf))
		if rem < n {
			n = rem
		}
		if _, err := r.ReadAt(buf[:n], pos); err != nil {
			return 0, err
		}
		crc = crc16.UpdateARC(crc, buf[:n])
		pos += n
		rem -= n
	}
	return crc, nil
}

// ParseHeaderFromReader validates an RNC header directly from an io.ReaderAt
// without reading the entire compressed payload into memory.
func ParseHeaderFromReader(r io.ReaderAt, size int64, allowStore bool) (Header, error) {
	if size < 8 {
		return Header{}, fmt.Errorf("rnc: data too short")
	}
	headLen := int64(19)
	if size < headLen {
		headLen = size
	}
	var head [19]byte
	if _, err := r.ReadAt(head[:headLen], 0); err != nil {
		return Header{}, err
	}
	if head[0] == 'R' && head[1] == 'N' && head[2] == 'C' && head[3] == 0 {
		if !allowStore {
			return Header{}, fmt.Errorf("rnc: method 0 store only valid in RNCA")
		}
		rawSize := binary.BigEndian.Uint32(head[4:8])
		if int64(8)+int64(rawSize) > size {
			return Header{}, fmt.Errorf("rnc: truncated stored entry")
		}
		return Header{
			Version:    VersionStore,
			HeaderSize: 8,
			RawSize:    rawSize,
			PackedSize: rawSize,
		}, nil
	}

	if size < 12 {
		return Header{}, fmt.Errorf("rnc: header too short")
	}
	sig := string(head[0:4])
	if sig != "RNC\x01" && sig != "RNC\x02" && sig != "...\x01" {
		return Header{}, fmt.Errorf("rnc: invalid signature")
	}
	rawSize := binary.BigEndian.Uint32(head[4:8])
	packedSize := binary.BigEndian.Uint32(head[8:12])
	if rawSize == 0 || packedSize == 0 {
		return Header{}, fmt.Errorf("rnc: zero size")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return Header{}, err
	}
	if _, err := archiveutil.CheckOutputSize(int64(packedSize), 0); err != nil {
		return Header{}, err
	}

	readByteAt := func(off int64) (byte, error) {
		var b [1]byte
		_, err := r.ReadAt(b[:], off)
		return b[0], err
	}

	var ver Version
	verifiedPackedCRC := false

	switch sig {
	case "RNC\x01":
		if size <= 18 {
			ver = Version1Old
		} else if int64(packedSize)+11 >= size {
			return Header{}, fmt.Errorf("rnc: packed size exceeds buffer")
		} else {
			newStart := head[18]
			oldStart, err := readByteAt(int64(packedSize) + 11)
			if err != nil {
				return Header{}, err
			}
			if (oldStart & 0x80) == 0 {
				ver = Version1New
			} else if (newStart&3) != 0 || (newStart&0x7c) == 0 {
				ver = Version1Old
			} else if int64(packedSize)+18 <= size {
				crcVal, err := streamCRC16ARC(r, 18, int64(packedSize))
				if err == nil && crcVal == binary.BigEndian.Uint16(head[14:16]) {
					ver = Version1New
					verifiedPackedCRC = true
				} else {
					ver = Version1Old
				}
			} else {
				ver = Version1Old
			}
		}
	case "RNC\x02":
		if size <= 18 {
			ver = Version2Old
		} else if int64(packedSize)+10 >= size {
			return Header{}, fmt.Errorf("rnc: packed size exceeds buffer")
		} else {
			newStart := head[18]
			oldStart, err := readByteAt(int64(packedSize) + 10)
			if err != nil {
				return Header{}, err
			}
			if (oldStart & 0x80) == 0 {
				ver = Version2New
			} else if (newStart & 0x30) == 0x30 {
				ver = Version2Old
			} else if int64(packedSize)+18 <= size {
				crcVal, err := streamCRC16ARC(r, 18, int64(packedSize))
				if err == nil && crcVal == binary.BigEndian.Uint16(head[14:16]) {
					ver = Version2New
					verifiedPackedCRC = true
				} else {
					ver = Version2Old
				}
			} else {
				ver = Version2Old
			}
		}
	case "...\x01":
		ver = Version1New
	}

	hdrSize := 18
	if ver == Version1Old || ver == Version2Old {
		hdrSize = 12
	}
	if int64(hdrSize)+int64(packedSize) > size {
		return Header{}, fmt.Errorf("rnc: truncated packed payload")
	}

	h := Header{
		Version:    ver,
		HeaderSize: hdrSize,
		RawSize:    rawSize,
		PackedSize: packedSize,
	}
	if hdrSize == 18 {
		h.RawCRC = binary.BigEndian.Uint16(head[12:14])
		h.PackedCRC = binary.BigEndian.Uint16(head[14:16])
		h.Chunks = head[17]
		h.HasCRC = true
		if !verifiedPackedCRC {
			got, err := streamCRC16ARC(r, 18, int64(packedSize))
			if err != nil {
				return Header{}, err
			}
			if got != h.PackedCRC {
				return Header{}, fmt.Errorf("rnc: packed CRC mismatch (got 0x%04x, want 0x%04x)", got, h.PackedCRC)
			}
		}
	}
	return h, nil
}

// Decode decompresses an RNC block starting at data[0].
func Decode(data []byte, allowStore bool) ([]byte, Header, error) {
	hdr, err := ParseHeader(data, allowStore)
	if err != nil {
		return nil, Header{}, err
	}
	if hdr.Version == VersionStore {
		out := make([]byte, hdr.RawSize)
		copy(out, data[8:8+hdr.RawSize])
		return out, hdr, nil
	}

	out, err := archiveutil.AllocOutput(int64(hdr.RawSize))
	if err != nil {
		return nil, Header{}, err
	}

	switch hdr.Version {
	case Version1Old:
		err = decodeOld(data, hdr, out, false)
	case Version2Old:
		err = decodeOld(data, hdr, out, true)
	case Version1New:
		err = decodeRNC1New(data, hdr, out)
	case Version2New:
		err = decodeRNC2New(data, hdr, out)
	default:
		return nil, Header{}, fmt.Errorf("rnc: unsupported version")
	}
	if err != nil {
		return nil, Header{}, err
	}
	return out, hdr, nil
}

func decodeOld(data []byte, hdr Header, raw []byte, rnc2 bool) error {
	in, err := cruncher.NewBackwardInput(data, 12, int(hdr.PackedSize)+12)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }

	lastDistanceBits := 12
	lastLengthBits := 10
	if rnc2 {
		b, err := in.ReadByte()
		if err != nil {
			return err
		}
		tmp := uint32(b) + 1
		lastDistanceBits = int(tmp & 0xf)
		lastLengthBits = int((tmp >> 4) + 1)
	}

	halfByte, err := in.ReadByte()
	if err != nil {
		return err
	}
	for i := uint(0); i < 7; i++ {
		if (halfByte & (1 << i)) != 0 {
			br.Reset(uint32(halfByte>>(i+1)), uint8(7-i))
			break
		}
	}

	out, err := cruncher.NewBackwardOutput(raw, 0, int(hdr.RawSize))
	if err != nil {
		return err
	}

	lenTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b0000, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b0010, Value: 1},
		cruncher.HuffCode{Length: 3, Code: 0b0110, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b1110, Value: 3},
		cruncher.HuffCode{Length: 4, Code: 0b1111, Value: 4},
	)
	distTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b00, Value: 1},
		cruncher.HuffCode{Length: 2, Code: 0b10, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b11, Value: 2},
	)

	litVLC1 := cruncher.NewVLC(1, 1, 2, 2, 3, 10)
	litVLC2 := cruncher.NewVLC(1, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
	lenVLC := cruncher.NewVLC(0, 0, 1, 2, lastLengthBits)
	distVLC := cruncher.NewVLC(5, 8, lastDistanceBits)

	for {
		var litLen uint32
		if rnc2 {
			litLen, err = litVLC2.DecodeCascade(readBits)
		} else {
			litLen, err = litVLC1.DecodeCascade(readBits)
		}
		if err != nil {
			return err
		}
		for i := uint32(0); i < litLen; i++ {
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(b); err != nil {
				return err
			}
		}
		if out.EOF() {
			break
		}

		lenBase, err := lenTree.Decode(readBit)
		if err != nil {
			return err
		}
		cnt, err := lenVLC.Decode(readBits, lenBase)
		if err != nil {
			return err
		}
		cnt += 2

		var dist uint32
		if cnt != 2 {
			distBase, err := distTree.Decode(readBit)
			if err != nil {
				return err
			}
			dist, err = distVLC.Decode(readBits, distBase)
			if err != nil {
				return err
			}
		} else {
			bit, err := readBit()
			if err != nil {
				return err
			}
			if bit == 0 {
				dist, err = readBits(6)
			} else {
				dist, err = readBits(9)
				dist += 64
			}
			if err != nil {
				return err
			}
		}

		copyDist := 1
		if dist != 0 {
			copyDist = int(dist + cnt - 1)
		}
		if err := out.Copy(copyDist, int(cnt)); err != nil {
			return err
		}
	}
	return nil
}

func decodeRNC1New(data []byte, hdr Header, raw []byte) error {
	in, err := cruncher.NewForwardInput(data, 18, int(hdr.PackedSize)+18, 1)
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	readBits := br.ReadBitsLE16
	readBit := func() (uint32, error) { return br.ReadBitsLE16(1) }

	out, err := cruncher.NewForwardOutput(raw, 0, int(hdr.RawSize))
	if err != nil {
		return err
	}

	readHuffTable := func() (*cruncher.HuffTree, error) {
		h := &cruncher.HuffTree{}
		length, err := readBits(5)
		if err != nil {
			return nil, err
		}
		if length == 0 {
			return h, nil
		}
		if length > 31 {
			return nil, cruncher.ErrDecompress
		}
		lens := make([]uint8, length)
		for i := uint32(0); i < length; i++ {
			v, err := readBits(4)
			if err != nil {
				return nil, err
			}
			lens[i] = uint8(v)
		}
		if err := h.CreateOrderly(lens); err != nil {
			return nil, err
		}
		return h, nil
	}

	huffDecode := func(h *cruncher.HuffTree) (uint32, error) {
		ret, err := h.Decode(readBit)
		if err != nil {
			return 0, err
		}
		if ret >= 2 {
			extra, err := readBits(ret - 1)
			if err != nil {
				return 0, err
			}
			ret = (uint32(1) << (ret - 1)) | extra
		}
		return ret, nil
	}

	processLiterals := func(litDec *cruncher.HuffTree) error {
		litLen, err := huffDecode(litDec)
		if err != nil {
			return err
		}
		for i := uint32(0); i < litLen; i++ {
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(b); err != nil {
				return err
			}
		}
		return nil
	}

	if _, err := readBits(2); err != nil {
		return err
	}
	for !out.EOF() {
		litDec, err := readHuffTable()
		if err != nil {
			return err
		}
		distDec, err := readHuffTable()
		if err != nil {
			return err
		}
		lenDec, err := readHuffTable()
		if err != nil {
			return err
		}
		count, err := readBits(16)
		if err != nil {
			return err
		}
		for sub := uint32(1); sub < count; sub++ {
			if err := processLiterals(litDec); err != nil {
				return err
			}
			dist, err := huffDecode(distDec)
			if err != nil {
				return err
			}
			subCnt, err := huffDecode(lenDec)
			if err != nil {
				return err
			}
			if err := out.Copy(int(dist+1), int(subCnt+2)); err != nil {
				return err
			}
		}
		if err := processLiterals(litDec); err != nil {
			return err
		}
	}

	if !out.EOF() {
		return fmt.Errorf("rnc: incomplete RNC1 output")
	}
	if got := crc16.ChecksumARC(raw); got != hdr.RawCRC {
		return fmt.Errorf("rnc: RNC1 CRC mismatch (got 0x%04x, want 0x%04x)", got, hdr.RawCRC)
	}
	return nil
}

func decodeRNC2New(data []byte, hdr Header, raw []byte) error {
	in, err := cruncher.NewForwardInput(data, 18, int(hdr.PackedSize)+18, 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }

	out, err := cruncher.NewForwardOutput(raw, 0, int(hdr.RawSize))
	if err != nil {
		return err
	}

	const (
		cmdLIT = iota
		cmdMOV
		cmdMV2
		cmdMV3
		cmdCND
	)
	cmdTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b0000, Value: cmdLIT},
		cruncher.HuffCode{Length: 2, Code: 0b0010, Value: cmdMOV},
		cruncher.HuffCode{Length: 3, Code: 0b0110, Value: cmdMV2},
		cruncher.HuffCode{Length: 4, Code: 0b1110, Value: cmdMV3},
		cruncher.HuffCode{Length: 4, Code: 0b1111, Value: cmdCND},
	)
	lenTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 2, Code: 0b000, Value: 4},
		cruncher.HuffCode{Length: 2, Code: 0b010, Value: 5},
		cruncher.HuffCode{Length: 3, Code: 0b010, Value: 6},
		cruncher.HuffCode{Length: 3, Code: 0b011, Value: 7},
		cruncher.HuffCode{Length: 3, Code: 0b110, Value: 8},
		cruncher.HuffCode{Length: 3, Code: 0b111, Value: 9},
	)
	distTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b000000, Value: 0},
		cruncher.HuffCode{Length: 3, Code: 0b000110, Value: 1},
		cruncher.HuffCode{Length: 4, Code: 0b001000, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b001001, Value: 3},
		cruncher.HuffCode{Length: 5, Code: 0b010101, Value: 4},
		cruncher.HuffCode{Length: 5, Code: 0b010111, Value: 5},
		cruncher.HuffCode{Length: 5, Code: 0b011101, Value: 6},
		cruncher.HuffCode{Length: 5, Code: 0b011111, Value: 7},
		cruncher.HuffCode{Length: 6, Code: 0b101000, Value: 8},
		cruncher.HuffCode{Length: 6, Code: 0b101001, Value: 9},
		cruncher.HuffCode{Length: 6, Code: 0b101100, Value: 10},
		cruncher.HuffCode{Length: 6, Code: 0b101101, Value: 11},
		cruncher.HuffCode{Length: 6, Code: 0b111000, Value: 12},
		cruncher.HuffCode{Length: 6, Code: 0b111001, Value: 13},
		cruncher.HuffCode{Length: 6, Code: 0b111100, Value: 14},
		cruncher.HuffCode{Length: 6, Code: 0b111101, Value: 15},
	)

	readDistance := func() (int, error) {
		dm, err := distTree.Decode(readBit)
		if err != nil {
			return 0, err
		}
		db, err := in.ReadByte()
		if err != nil {
			return 0, err
		}
		return int((uint32(db) | (dm << 8)) + 1), nil
	}

	if _, err := readBit(); err != nil {
		return err
	}
	if _, err := readBit(); err != nil {
		return err
	}

	var foundChunks uint8
	done := false
	for !done && (hdr.Chunks == 0 || foundChunks < hdr.Chunks) {
		cmd, err := cmdTree.Decode(readBit)
		if err != nil {
			return err
		}
		switch cmd {
		case cmdLIT:
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(b); err != nil {
				return err
			}
		case cmdMOV:
			cnt, err := lenTree.Decode(readBit)
			if err != nil {
				return err
			}
			if cnt != 9 {
				dist, err := readDistance()
				if err != nil {
					return err
				}
				if err := out.Copy(dist, int(cnt)); err != nil {
					return err
				}
			} else {
				v, err := readBits(4)
				if err != nil {
					return err
				}
				rep := (v + 3) * 4
				for i := uint32(0); i < rep; i++ {
					b, err := in.ReadByte()
					if err != nil {
						return err
					}
					if err := out.WriteByte(b); err != nil {
						return err
					}
				}
			}
		case cmdMV2:
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.Copy(int(b)+1, 2); err != nil {
				return err
			}
		case cmdMV3:
			dist, err := readDistance()
			if err != nil {
				return err
			}
			if err := out.Copy(dist, 3); err != nil {
				return err
			}
		case cmdCND:
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			if b != 0 {
				dist, err := readDistance()
				if err != nil {
					return err
				}
				if err := out.Copy(dist, int(b)+8); err != nil {
					return err
				}
			} else {
				foundChunks++
				more, err := readBit()
				if err != nil {
					return err
				}
				done = (more == 0)
			}
		}
	}

	if !out.EOF() || (hdr.Chunks != 0 && hdr.Chunks != foundChunks) {
		return fmt.Errorf("rnc: incomplete RNC2 output")
	}
	if got := crc16.ChecksumARC(raw); got != hdr.RawCRC {
		return fmt.Errorf("rnc: RNC2 CRC mismatch (got 0x%04x, want 0x%04x)", got, hdr.RawCRC)
	}
	return nil
}

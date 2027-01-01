// Package mmcmp implements extraction for Emmanuel Giasson's Music Module
// Compressor (MMCMP / "ziRCONia") files.
package mmcmp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for MMCMP ("ziRCONia") compressed music modules.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "mmcmp" }
func (f *Format) Name() string         { return "Music Module Compressor (MMCMP)" }
func (f *Format) Extensions() []string { return []string{"mmcmp"} }
func (f *Format) Headerless() bool     { return false }

type mmcmpHeader struct {
	version      uint16
	numBlocks    uint16
	rawSize      int64
	blocksOffset int64
	blockAddrs   []int64
}

func parseHeader(r io.ReaderAt, size int64) (*mmcmpHeader, error) {
	if size < 24 {
		return nil, fmt.Errorf("mmcmp: file too short")
	}
	var hdr [24]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:8]) != "ziRCONia" || binary.LittleEndian.Uint16(hdr[8:10]) != 14 {
		return nil, fmt.Errorf("mmcmp: invalid signature")
	}
	version := binary.LittleEndian.Uint16(hdr[10:12])
	numBlocks := binary.LittleEndian.Uint16(hdr[12:14])
	rawSize := int64(binary.LittleEndian.Uint32(hdr[14:18]))
	blocksOff := int64(binary.LittleEndian.Uint32(hdr[18:22]))

	if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
		return nil, fmt.Errorf("mmcmp: %w", err)
	}
	if blocksOff < 24 || blocksOff+int64(numBlocks)*4 > size {
		return nil, fmt.Errorf("mmcmp: block table out of bounds")
	}

	tblBuf := make([]byte, int(numBlocks)*4)
	if _, err := r.ReadAt(tblBuf, blocksOff); err != nil {
		return nil, err
	}
	addrs := make([]int64, numBlocks)
	var bHdr [20]byte
	for i := 0; i < int(numBlocks); i++ {
		addr := int64(binary.LittleEndian.Uint32(tblBuf[4*i : 4*i+4]))
		if addr < 24 || addr+20 > size {
			return nil, fmt.Errorf("mmcmp: block %d header out of bounds", i)
		}
		if _, err := r.ReadAt(bHdr[:], addr); err != nil {
			return nil, err
		}
		packedBlk := int64(binary.LittleEndian.Uint32(bHdr[4:8]))
		subBlks := int64(binary.LittleEndian.Uint16(bHdr[12:14]))
		if addr+20+subBlks*8+packedBlk > size {
			return nil, fmt.Errorf("mmcmp: block %d data out of bounds", i)
		}
		addrs[i] = addr
	}

	return &mmcmpHeader{
		version:      version,
		numBlocks:    numBlocks,
		rawSize:      rawSize,
		blocksOffset: blocksOff,
		blockAddrs:   addrs,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("MMCMP v%x", h.version),
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.mod"
	}
	if strings.HasSuffix(strings.ToLower(base), ".mmcmp") && len(base) > 6 {
		return base[:len(base)-6]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.rawSize,
		CompressedSize: size,
		Method:         "MMCMP",
	}}, nil
}

type lsbSliceBits struct {
	data   []byte
	pos    int
	bitBuf uint64
	nBits  uint
}

func (b *lsbSliceBits) readBits(n uint) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	for b.nBits < n {
		if b.pos >= len(b.data) {
			return 0, io.ErrUnexpectedEOF
		}
		b.bitBuf |= uint64(b.data[b.pos]) << b.nBits
		b.pos++
		b.nBits += 8
	}
	v := uint32(b.bitBuf & ((uint64(1) << n) - 1))
	b.bitBuf >>= n
	b.nBits -= n
	return v, nil
}

var (
	extraBits8  = [8]uint{3, 3, 3, 3, 2, 1, 0, 0}
	extraBits16 = [16]uint{4, 4, 4, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
)

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}

	rawData := make([]byte, h.rawSize)

	for blkIdx, addr := range h.blockAddrs {
		unpackedBlk := binary.LittleEndian.Uint32(data[addr : addr+4])
		packedBlk := binary.LittleEndian.Uint32(data[addr+4 : addr+8])
		fileChecksum := binary.LittleEndian.Uint32(data[addr+8 : addr+12])
		subBlks := uint32(binary.LittleEndian.Uint16(data[addr+12 : addr+14]))
		flags := binary.LittleEndian.Uint16(data[addr+14 : addr+16])
		packTableSize := uint32(binary.LittleEndian.Uint16(data[addr+16 : addr+18]))
		bitCount := uint(binary.LittleEndian.Uint16(data[addr+18:addr+20])) + 1

		if packTableSize > packedBlk {
			return fmt.Errorf("mmcmp: block %d packTableSize %d > packedBlk %d", blkIdx, packTableSize, packedBlk)
		}

		tableOff := addr + 20 + int64(subBlks)*8
		streamStart := tableOff + int64(packTableSize)
		streamEnd := tableOff + int64(packedBlk)
		if streamEnd > size {
			return fmt.Errorf("mmcmp: block %d stream out of bounds", blkIdx)
		}
		stream := data[streamStart:streamEnd]

		var curSub uint32
		var outOff, outRem uint32
		var checksum, checksumPartial, checksumRot uint32

		writeByte := func(val byte, allowOverrun bool) error {
			for outRem == 0 {
				if allowOverrun && curSub >= subBlks {
					return nil
				}
				if curSub >= subBlks {
					return fmt.Errorf("mmcmp: block %d sub-block overrun", blkIdx)
				}
				sbOff := addr + 20 + int64(curSub)*8
				outOff = binary.LittleEndian.Uint32(data[sbOff : sbOff+4])
				outRem = binary.LittleEndian.Uint32(data[sbOff+4 : sbOff+8])
				if int64(outOff)+int64(outRem) > h.rawSize {
					return fmt.Errorf("mmcmp: block %d sub-block %d out of bounds", blkIdx, curSub)
				}
				curSub++
			}
			outRem--
			rawData[outOff] = val
			outOff++

			if h.version >= 0x1310 {
				checksum ^= uint32(val)
				checksum = (checksum << 1) | (checksum >> 31)
			} else {
				checksumPartial |= uint32(val) << checksumRot
				checksumRot += 8
				if checksumRot == 32 {
					checksum ^= checksumPartial
					checksumPartial = 0
					checksumRot = 0
				}
			}
			return nil
		}

		if flags&0x01 == 0 {
			// Uncompressed block
			for j := 0; j < len(stream); j++ {
				if err := writeByte(stream[j], false); err != nil {
					return err
				}
			}
		} else if flags&0x04 == 0 {
			// 8-bit compressed block
			if bitCount > 8 {
				return fmt.Errorf("mmcmp: block %d invalid 8-bit bitCount %d", blkIdx, bitCount)
			}
			br := &lsbSliceBits{data: stream}
			var oldVal [2]byte
			chIdx := 0
			for j := uint32(0); j < unpackedBlk; j++ {
				eb := extraBits8[bitCount-1]
				thresh := uint32((1 << bitCount) - (1 << (3 - eb)))
				val, err := br.readBits(bitCount)
				if err != nil {
					return fmt.Errorf("mmcmp: block %d decode: %w", blkIdx, err)
				}
				if val >= thresh {
					ex, err := br.readBits(eb)
					if err != nil {
						return fmt.Errorf("mmcmp: block %d decode: %w", blkIdx, err)
					}
					newBC := uint((ex | ((val - thresh) << eb)) + 1)
					if newBC != bitCount {
						if newBC == 0 || newBC > 8 {
							return fmt.Errorf("mmcmp: block %d invalid new bitCount %d", blkIdx, newBC)
						}
						bitCount = newBC
						j--
						continue
					}
					low3, err := br.readBits(3)
					if err != nil {
						return fmt.Errorf("mmcmp: block %d decode: %w", blkIdx, err)
					}
					val = 0xF8 | low3
					if val == 0xFF {
						stop, err := br.readBits(1)
						if err != nil {
							return fmt.Errorf("mmcmp: block %d decode: %w", blkIdx, err)
						}
						if stop != 0 {
							break
						}
					}
				}
				if val >= packTableSize {
					return fmt.Errorf("mmcmp: block %d table index %d >= %d", blkIdx, val, packTableSize)
				}
				b := data[tableOff+int64(val)]
				if flags&0x02 != 0 {
					b += oldVal[chIdx]
					oldVal[chIdx] = b
					if flags&0x100 != 0 {
						chIdx ^= 1
					}
				}
				if err := writeByte(b, false); err != nil {
					return err
				}
			}
		} else {
			// 16-bit compressed block
			if bitCount > 16 {
				return fmt.Errorf("mmcmp: block %d invalid 16-bit bitCount %d", blkIdx, bitCount)
			}
			br := &lsbSliceBits{data: stream}
			var oldVal [2]int16
			chIdx := 0
			for j := uint32(0); j < unpackedBlk; j += 2 {
				eb := extraBits16[bitCount-1]
				thresh := uint32((1 << bitCount) - (1 << (4 - eb)))
				val, err := br.readBits(bitCount)
				if err != nil {
					return fmt.Errorf("mmcmp: block %d decode16: %w", blkIdx, err)
				}
				if val >= thresh {
					ex, err := br.readBits(eb)
					if err != nil {
						return fmt.Errorf("mmcmp: block %d decode16: %w", blkIdx, err)
					}
					newBC := uint((ex | ((val - thresh) << eb)) + 1)
					if newBC != bitCount {
						if newBC == 0 || newBC > 16 {
							return fmt.Errorf("mmcmp: block %d invalid new bitCount16 %d", blkIdx, newBC)
						}
						bitCount = newBC
						j -= 2
						continue
					}
					low4, err := br.readBits(4)
					if err != nil {
						return fmt.Errorf("mmcmp: block %d decode16: %w", blkIdx, err)
					}
					val = 0xFFF0 | low4
					if val == 0xFFFF {
						stop, err := br.readBits(1)
						if err != nil {
							return fmt.Errorf("mmcmp: block %d decode16: %w", blkIdx, err)
						}
						if stop != 0 {
							break
						}
					}
				}
				sVal := int32(uint16(val))
				if sVal&1 != 0 {
					sVal = -sVal - 1
				}
				sVal >>= 1
				if flags&0x02 != 0 {
					sVal += int32(oldVal[chIdx])
					oldVal[chIdx] = int16(sVal)
					if flags&0x100 != 0 {
						chIdx ^= 1
					}
				} else if flags&0x200 == 0 {
					sVal ^= 0x8000
				}
				if flags&0x400 != 0 {
					if err := writeByte(byte(sVal>>8), false); err != nil {
						return err
					}
					if err := writeByte(byte(sVal), true); err != nil {
						return err
					}
				} else {
					if err := writeByte(byte(sVal), false); err != nil {
						return err
					}
					if err := writeByte(byte(sVal>>8), true); err != nil {
						return err
					}
				}
			}
		}

		if checksum != fileChecksum {
			return fmt.Errorf("mmcmp: block %d checksum mismatch (got 0x%08x, want 0x%08x)", blkIdx, checksum, fileChecksum)
		}
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(rawData)),
		CompressedSize: size,
		Method:         "MMCMP",
	}, bytes.NewReader(rawData))
}

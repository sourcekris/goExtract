// Package dms implements extraction for Amiga Disk Masher System ("DMS!")
// floppy disk archives across all 7 compression modes (NONE, SIMPLE RLE,
// QUICK, MEDIUM, DEEP, HEAVY1, HEAVY2), including automatic 16-bit
// obfuscation key recovery and full header/track/data CRC-16 verification.
package dms

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga DMS disk archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "dms" }
func (f *Format) Name() string         { return "Amiga Disk Masher System (DMS)" }
func (f *Format) Extensions() []string { return []string{"dms"} }
func (f *Format) Headerless() bool     { return false }

var modeContextSizes = [7]int{0, 0, 256, 16384, 16384, 4096, 8192}

type trackChunk struct {
	offset    int
	trackNo   uint16
	packedLen int
	tmpLen    int
	rawLen    int
	dataSum   uint16
	dataCRC   uint16
	flags     uint8
	mode      uint8
}

type header struct {
	obfuscated    bool
	isHD          bool
	trackSize     int
	minTrack      int
	rawOffset     int
	rawSize       int
	imageSize     int
	packedSize    int
	contextSize   int
	tmpBufferSize int
	tracks        []trackChunk
}

func parseArchive(r io.ReaderAt, size int64, verifyCRC bool) (*header, error) {
	if size < 56 {
		return nil, fmt.Errorf("dms: file too short")
	}
	var head [56]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != "DMS!" {
		return nil, fmt.Errorf("dms: invalid magic")
	}
	if verifyCRC && crc16.ChecksumARC(head[4:54]) != binary.BigEndian.Uint16(head[54:56]) {
		return nil, fmt.Errorf("dms: header CRC-16 mismatch")
	}
	info := binary.BigEndian.Uint16(head[10:12])
	if (info & 32) != 0 {
		return nil, fmt.Errorf("dms: MS-DOS disk images not supported")
	}
	if binary.BigEndian.Uint16(head[50:52]) > 6 {
		return nil, fmt.Errorf("dms: unsupported compression mode (FMS or unknown)")
	}

	h := &header{
		obfuscated: (info & 2) != 0,
		isHD:       (info & 16) != 0,
		trackSize:  11264,
		minTrack:   80,
	}
	if h.isHD {
		h.trackSize = 22528
	}

	offset := int64(56)
	var accounted int64
	var lastTrackSize int
	numTracks := 0
	prevTrack := uint16(0)
	var trHdr [20]byte

	for offset+20 < size {
		if _, err := r.ReadAt(trHdr[:], offset); err != nil {
			return nil, err
		}
		if trHdr[0] != 'T' || trHdr[1] != 'R' {
			if accounted == 0 {
				return nil, fmt.Errorf("dms: missing TR track marker")
			}
			break
		}
		trackNo := binary.BigEndian.Uint16(trHdr[2:4])
		if trackNo < prevTrack {
			break
		}
		if verifyCRC && crc16.ChecksumARC(trHdr[0:18]) != binary.BigEndian.Uint16(trHdr[18:20]) {
			return nil, fmt.Errorf("dms: track %d header CRC-16 mismatch", trackNo)
		}
		mode := trHdr[13]
		if mode > 6 {
			return nil, fmt.Errorf("dms: invalid track %d mode %d", trackNo, mode)
		}
		if modeContextSizes[mode] > h.contextSize {
			h.contextSize = modeContextSizes[mode]
		}
		flags := trHdr[12]
		tmpLen := int(binary.BigEndian.Uint16(trHdr[8:10]))
		if (mode >= 2 && mode <= 4) || (mode >= 5 && (flags&4) != 0) {
			if tmpLen > h.tmpBufferSize {
				h.tmpBufferSize = tmpLen
			}
		}
		packedLen := int(binary.BigEndian.Uint16(trHdr[6:8]))
		if offset+20+int64(packedLen) > size {
			return nil, fmt.Errorf("dms: track %d exceeds archive bounds", trackNo)
		}
		dataCRC := binary.BigEndian.Uint16(trHdr[16:18])
		if verifyCRC {
			chunk, err := archiveutil.ReadSlice(r, size, offset+20, int64(packedLen))
			if err != nil {
				return nil, err
			}
			if crc16.ChecksumARC(chunk) != dataCRC {
				return nil, fmt.Errorf("dms: track %d packed data CRC-16 mismatch", trackNo)
			}
		}
		rawLen := int(binary.BigEndian.Uint16(trHdr[10:12]))
		if trackNo < 80 {
			if int(trackNo) >= numTracks {
				lastTrackSize = rawLen
			}
			if int(trackNo) < h.minTrack {
				h.minTrack = int(trackNo)
			}
			if int(trackNo) > numTracks {
				numTracks = int(trackNo)
			}
			prevTrack = trackNo
		}

		h.tracks = append(h.tracks, trackChunk{
			offset:    int(offset),
			trackNo:   trackNo,
			packedLen: packedLen,
			tmpLen:    tmpLen,
			rawLen:    rawLen,
			dataSum:   binary.BigEndian.Uint16(trHdr[14:16]),
			dataCRC:   dataCRC,
			flags:     flags,
			mode:      mode,
		})
		offset += 20 + int64(packedLen)
		accounted += int64(packedLen)
		if trackNo >= 79 && trackNo < 0x8000 {
			break
		}
	}

	if h.minTrack >= numTracks && !(h.minTrack == numTracks && lastTrackSize > 0) {
		return nil, fmt.Errorf("dms: no valid tracks found")
	}
	h.rawOffset = h.minTrack * h.trackSize
	h.rawSize = (numTracks-h.minTrack)*h.trackSize + lastTrackSize
	h.imageSize = h.trackSize * 80
	h.packedSize = int(offset)
	if _, err := archiveutil.CheckOutputSize(int64(h.imageSize), 0); err != nil {
		return nil, err
	}
	return h, nil
}

type obfInput struct {
	data       []byte
	cur        int
	end        int
	obfuscated bool
	passAcc    uint16
}

func (o *obfInput) reset(start, end int) {
	o.cur = start
	o.end = end
}

func (o *obfInput) setCode(code uint16) {
	o.passAcc = code
}

func (o *obfInput) eof() bool { return o.cur >= o.end }

func (o *obfInput) ReadByte() (byte, error) {
	if o.cur >= o.end {
		return 0, cruncher.ErrDecompress
	}
	ch := o.data[o.cur]
	o.cur++
	if !o.obfuscated {
		return ch, nil
	}
	ret := ch ^ byte(o.passAcc)
	o.passAcc = (o.passAcc >> 1) + uint16(ch)
	return ret, nil
}

func (o *obfInput) ReadBE16() (uint16, error) { return 0, cruncher.ErrDecompress }
func (o *obfInput) ReadLE16() (uint16, error) { return 0, cruncher.ErrDecompress }
func (o *obfInput) ReadBE32() (uint32, error) { return 0, cruncher.ErrDecompress }
func (o *obfInput) Available() int            { return o.end - o.cur }

func sum16(b []byte) uint16 {
	var s uint16
	for _, v := range b {
		s += uint16(v)
	}
	return s
}

func decode(data []byte, h *header) ([]byte, error) {
	raw, err := archiveutil.AllocOutput(int64(h.imageSize))
	if err != nil {
		return nil, err
	}
	var restart uint32
	if !h.obfuscated {
		if err := decodeAttempt(data, h, raw, &restart); err != nil {
			return nil, err
		}
		return raw, nil
	}
	for restart < 0x20000 {
		clear(raw)
		if err := decodeAttempt(data, h, raw, &restart); err == nil {
			return raw, nil
		}
		restart++
	}
	return nil, fmt.Errorf("dms: failed to recover obfuscation key")
}

func decodeAttempt(data []byte, h *header, disk []byte, restartPos *uint32) error {
	ctxBuf := make([]byte, h.contextSize)
	tmpBuf := make([]byte, h.tmpBufferSize)
	limited := ^uint32(0)

	in := &obfInput{data: data, obfuscated: h.obfuscated}
	br := cruncher.NewMSBBitReader(in)
	initIn := func(start, length int) {
		in.reset(start, start+length)
		br.Reset(0, 0)
	}
	finishIn := func() {
		if h.obfuscated && limited == ^uint32(0) {
			for !in.eof() {
				_, _ = in.ReadByte()
			}
		}
	}
	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }

	doInitCtx := true
	var ctxLoc uint32
	var deepDec *cruncher.DynamicHuffman
	initCtx := func() {
		if doInitCtx {
			clear(ctxBuf)
			ctxLoc = 0
			deepDec = nil
			doInitCtx = false
		}
	}

	unpackNone := func(out *cruncher.ForwardOutput) error {
		for i := uint32(0); i < limited && !out.EOF(); i++ {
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

	unRLE := func(out *cruncher.ForwardOutput, src cruncher.ByteWordSource) error {
		for !out.EOF() {
			if uint32(out.Offset()) >= limited {
				return nil
			}
			ch, err := src.ReadByte()
			if err != nil {
				return err
			}
			cnt := uint32(1)
			if ch == 0x90 {
				c1, err := src.ReadByte()
				if err != nil {
					return err
				}
				cnt = uint32(c1)
				if cnt == 0 {
					cnt = 1
				} else {
					ch, err = src.ReadByte()
					if err != nil {
						return err
					}
				}
				if cnt == 0xff {
					hi, err := src.ReadByte()
					if err != nil {
						return err
					}
					lo, err := src.ReadByte()
					if err != nil {
						return err
					}
					cnt = uint32(hi)<<8 | uint32(lo)
				}
			}
			for i := uint32(0); i < cnt; i++ {
				if err := out.WriteByte(ch); err != nil {
					return err
				}
			}
		}
		return nil
	}

	unpackQuick := func(out *cruncher.ForwardOutput) error {
		initCtx()
		for !out.EOF() {
			if uint32(out.Offset()) >= limited {
				return nil
			}
			b, err := readBits(1)
			if err != nil {
				return err
			}
			if b != 0 {
				v, err := readBits(8)
				if err != nil {
					return err
				}
				ctxBuf[ctxLoc] = byte(v)
				ctxLoc = (ctxLoc + 1) & 0xff
				if err := out.WriteByte(byte(v)); err != nil {
					return err
				}
			} else {
				c, err := readBits(2)
				if err != nil {
					return err
				}
				cnt := c + 2
				d, err := readBits(8)
				if err != nil {
					return err
				}
				off := byte(ctxLoc - d - 1)
				for i := uint32(0); i < cnt; i++ {
					v := ctxBuf[(uint32(off)+i)&0xff]
					ctxBuf[ctxLoc] = v
					ctxLoc = (ctxLoc + 1) & 0xff
					if err := out.WriteByte(v); err != nil {
						return err
					}
				}
			}
		}
		ctxLoc = (ctxLoc + 5) & 0xff
		return nil
	}

	lenVLC := cruncher.NewVLC(7, 7, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 11, 11, 11, 12)

	unpackMedium := func(out *cruncher.ForwardOutput) error {
		initCtx()
		for !out.EOF() {
			if uint32(out.Offset()) >= limited {
				return nil
			}
			b, err := readBits(1)
			if err != nil {
				return err
			}
			if b != 0 {
				v, err := readBits(8)
				if err != nil {
					return err
				}
				ctxBuf[ctxLoc] = byte(v)
				ctxLoc = (ctxLoc + 1) & 0x3fff
				if err := out.WriteByte(byte(v)); err != nil {
					return err
				}
			} else {
				base, err := readBits(4)
				if err != nil {
					return err
				}
				cnt, err := lenVLC.Decode(readBits, base)
				if err != nil {
					return err
				}
				rawDist, err := lenVLC.Decode(func(c uint32) (uint32, error) {
					v, err := readBits(c - 4)
					if err != nil {
						return 0, err
					}
					return ((cnt & 0xf) << (c - 4)) | v, nil
				}, (cnt>>4)&0xf)
				if err != nil {
					return err
				}
				cnt = (cnt >> 8) + 3
				off := ctxLoc - rawDist - 1
				for i := uint32(0); i < cnt; i++ {
					v := ctxBuf[(off+i)&0x3fff]
					ctxBuf[ctxLoc] = v
					ctxLoc = (ctxLoc + 1) & 0x3fff
					if err := out.WriteByte(v); err != nil {
						return err
					}
				}
			}
		}
		ctxLoc = (ctxLoc + 66) & 0x3fff
		return nil
	}

	unpackDeep := func(out *cruncher.ForwardOutput) error {
		initCtx()
		if deepDec == nil {
			var err error
			deepDec, err = cruncher.NewDynamicHuffman(314, 314)
			if err != nil {
				return err
			}
		}
		for !out.EOF() {
			if uint32(out.Offset()) >= limited {
				return nil
			}
			sym, err := deepDec.Decode(readBit)
			if err != nil {
				return err
			}
			if deepDec.MaxFrequency() == 0x8000 {
				deepDec.Halve()
			}
			if err := deepDec.Update(sym); err != nil {
				return err
			}
			if sym < 256 {
				ctxBuf[ctxLoc] = byte(sym)
				ctxLoc = (ctxLoc + 1) & 0x3fff
				if err := out.WriteByte(byte(sym)); err != nil {
					return err
				}
			} else {
				cnt := sym - 253
				base, err := readBits(4)
				if err != nil {
					return err
				}
				d, err := lenVLC.Decode(readBits, base)
				if err != nil {
					return err
				}
				off := ctxLoc - d - 1
				for i := uint32(0); i < cnt; i++ {
					v := ctxBuf[(off+i)&0x3fff]
					ctxBuf[ctxLoc] = v
					ctxLoc = (ctxLoc + 1) & 0x3fff
					if err := out.WriteByte(v); err != nil {
						return err
					}
				}
			}
		}
		ctxLoc = (ctxLoc + 60) & 0x3fff
		return nil
	}

	var symDec, offDec *cruncher.HuffTree
	heavyLastInit := false
	var heavyLastOff uint32

	readHeavyTable := func(countBits, valueBits uint32) (*cruncher.HuffTree, error) {
		tree := &cruncher.HuffTree{}
		cnt, err := readBits(countBits)
		if err != nil {
			return nil, err
		}
		if cnt == 0 {
			idx, err := readBits(countBits)
			if err != nil {
				return nil, err
			}
			tree.SetEmpty(idx)
			return tree, nil
		}
		lens := make([]uint8, cnt)
		var sum uint64
		for i := uint32(0); i < cnt; i++ {
			b, err := readBits(valueBits)
			if err != nil {
				return nil, err
			}
			if b != 0 {
				sum += uint64(1) << (32 - b)
				if sum > (uint64(1) << 32) {
					return nil, cruncher.ErrDecompress
				}
			}
			lens[i] = uint8(b)
		}
		if err := tree.CreateOrderly(lens); err != nil {
			return nil, err
		}
		return tree, nil
	}

	unpackHeavy := func(out *cruncher.ForwardOutput, initTables, use8k bool) error {
		initCtx()
		if !heavyLastInit {
			if use8k {
				heavyLastOff = 0
			} else {
				heavyLastOff = ^uint32(0)
			}
			heavyLastInit = true
		}
		if initTables {
			var err error
			symDec, err = readHeavyTable(9, 5)
			if err != nil {
				return err
			}
			offDec, err = readHeavyTable(5, 4)
			if err != nil {
				return err
			}
		}
		if symDec == nil || offDec == nil {
			return cruncher.ErrDecompress
		}
		mask := uint32(0xfff)
		bitLen := uint32(13)
		if use8k {
			mask = 0x1fff
			bitLen = 14
		}
		for !out.EOF() {
			if uint32(out.Offset()) >= limited {
				return nil
			}
			sym, err := symDec.Decode(readBit)
			if err != nil {
				return err
			}
			if sym < 256 {
				ctxBuf[ctxLoc] = byte(sym)
				ctxLoc = (ctxLoc + 1) & mask
				if err := out.WriteByte(byte(sym)); err != nil {
					return err
				}
			} else {
				cnt := sym - 253
				offLen, err := offDec.Decode(readBit)
				if err != nil {
					return err
				}
				rawOff := heavyLastOff
				if offLen != bitLen {
					if offLen != 0 {
						v, err := readBits(offLen - 1)
						if err != nil {
							return err
						}
						rawOff = (uint32(1) << (offLen - 1)) | v
					} else {
						rawOff = 0
					}
					heavyLastOff = rawOff
				}
				off := ctxLoc - rawOff - 1
				for i := uint32(0); i < cnt; i++ {
					v := ctxBuf[(off+i)&mask]
					ctxBuf[ctxLoc] = v
					ctxLoc = (ctxLoc + 1) & mask
					if err := out.WriteByte(v); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	codeFixed := false

	for _, tr := range h.tracks {
		if tr.trackNo == 80 {
			break
		}
		if tr.trackNo >= 0x8000 {
			initIn(tr.offset+20, tr.packedLen)
			finishIn()
			continue
		}
		if tr.rawLen > h.trackSize || tr.trackNo > 80 {
			return cruncher.ErrDecompress
		}
		dstOff := int(tr.trackNo) * h.trackSize
		if dstOff+tr.rawLen > len(disk) {
			return cruncher.ErrDecompress
		}

		handleTrackSize := func(out *cruncher.ForwardOutput) error {
			if limited != ^uint32(0) {
				return nil
			}
			if !out.EOF() && (out.Offset()&0x3ff) != 0 {
				return cruncher.ErrDecompress
			}
			return nil
		}

		processBlock := func(doRLE bool, fn func(*cruncher.ForwardOutput) error) error {
			applyFix := func(out *cruncher.ForwardOutput) error {
				if tr.mode >= 5 && !h.obfuscated {
					missing := out.EndOffset() - out.Offset()
					if missing > 1 {
						return cruncher.ErrDecompress
					}
					protoSum := sum16(disk[dstOff : dstOff+tr.rawLen-missing])
					for i := 0; i < missing; i++ {
						if err := out.WriteByte(0); err != nil {
							return err
						}
					}
					if protoSum != tr.dataSum {
						last := disk[out.Offset()-1]
						protoSum -= uint16(last)
						fix := tr.dataSum - protoSum
						if fix >= 0x100 {
							return cruncher.ErrDecompress
						}
						disk[out.Offset()-1] = byte(fix)
					}
					return nil
				}
				return handleTrackSize(out)
			}

			initIn(tr.offset+20, tr.packedLen)
			if doRLE {
				tmpOut, err := cruncher.NewForwardOutput(tmpBuf, 0, tr.tmpLen)
				if err != nil {
					return err
				}
				_ = fn(tmpOut)
				finishIn()
				produced := tmpOut.Offset()
				tmpIn, err := cruncher.NewForwardInput(tmpBuf, 0, produced, 0)
				if err != nil {
					return err
				}
				out, err := cruncher.NewForwardOutput(disk, dstOff, dstOff+tr.rawLen)
				if err != nil {
					return err
				}
				_ = unRLE(out, tmpIn)
				if err := applyFix(out); err != nil {
					return err
				}
			} else {
				out, err := cruncher.NewForwardOutput(disk, dstOff, dstOff+tr.rawLen)
				if err != nil {
					return err
				}
				_ = fn(out)
				if err := applyFix(out); err != nil {
					return err
				}
			}
			finishIn()
			return nil
		}

		processBlockCode := func(doRLE bool, fn func(*cruncher.ForwardOutput) error) error {
			if !h.obfuscated || int(tr.trackNo) != h.minTrack || codeFixed {
				return processBlock(doRLE, fn)
			}
			// Fast pass on track 0 looking for Amiga "DOS\x" bootblock signature.
			if tr.trackNo == 0 && *restartPos < 0x10000 {
				for ; *restartPos < 0x10000; *restartPos++ {
					doInitCtx = true
					heavyLastInit = false
					in.setCode(uint16(*restartPos))
					limited = uint32(dstOff + 8)
					if err := processBlock(doRLE, fn); err != nil {
						continue
					}
					if disk[0] != 'D' || disk[1] != 'O' || disk[2] != 'S' {
						continue
					}
					doInitCtx = true
					heavyLastInit = false
					in.setCode(uint16(*restartPos))
					limited = ^uint32(0)
					if err := processBlock(doRLE, fn); err != nil {
						continue
					}
					if sum16(disk[dstOff:dstOff+tr.rawLen]) != tr.dataSum {
						continue
					}
					codeFixed = true
					return nil
				}
			}
			// General brute-force pass across all 65,536 16-bit keys.
			limited = ^uint32(0)
			for ; *restartPos < 0x20000; *restartPos++ {
				doInitCtx = true
				heavyLastInit = false
				in.setCode(uint16(*restartPos))
				if err := processBlock(doRLE, fn); err != nil {
					continue
				}
				if sum16(disk[dstOff:dstOff+tr.rawLen]) != tr.dataSum {
					continue
				}
				codeFixed = true
				return nil
			}
			return cruncher.ErrDecompress
		}

		rawLenCheck := tr.rawLen
		var err error
		switch tr.mode {
		case 0:
			err = processBlockCode(false, unpackNone)
			rawLenCheck = tr.packedLen
		case 1:
			err = processBlockCode(false, func(out *cruncher.ForwardOutput) error {
				if e := unRLE(out, in); e != nil {
					return e
				}
				return handleTrackSize(out)
			})
		case 2:
			err = processBlockCode(true, unpackQuick)
		case 3:
			err = processBlockCode(true, unpackMedium)
		case 4:
			err = processBlockCode(true, unpackDeep)
		case 5, 6:
			initTables := (tr.flags & 2) != 0
			doRLE := (tr.flags & 4) != 0
			use8k := tr.mode == 6
			err = processBlockCode(doRLE, func(out *cruncher.ForwardOutput) error {
				return unpackHeavy(out, initTables, use8k)
			})
		default:
			return cruncher.ErrDecompress
		}
		if err != nil {
			return err
		}
		if (tr.flags & 1) == 0 {
			doInitCtx = true
		}
		if rawLenCheck > 0 && dstOff+rawLenCheck <= len(disk) {
			if got := sum16(disk[dstOff : dstOff+rawLenCheck]); got != tr.dataSum {
				return fmt.Errorf("dms: track %d checksum mismatch (got 0x%04x, want 0x%04x)", tr.trackNo, got, tr.dataSum)
			}
		}
	}
	return nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.adf"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".dms") && len(base) > 4 {
		return base[:len(base)-4] + ".adf"
	}
	return base + ".adf"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseArchive(r, size, true)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "DD"
	if h.isHD {
		v = "HD"
	}
	if h.obfuscated {
		v += "-Obf"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: v}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseArchive(r, size, false)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.imageSize),
		CompressedSize: int64(h.packedSize),
		Method:         "DMS",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseArchive(r, size, true)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, int64(h.packedSize))
	if err != nil {
		return err
	}
	disk, err := decode(data, h)
	if err != nil {
		return err
	}
	entry := format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(disk)),
		CompressedSize: int64(h.packedSize),
		Method:         "DMS",
	}
	return sink.WriteEntry(entry, bytes.NewReader(disk))
}

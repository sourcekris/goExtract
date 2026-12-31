// Package powerpacker implements extraction for Amiga PowerPacker (PP11, PP20,
// PX20 obfuscated with automatic key recovery, and clones CHFC/DEN!/DXS9/H.D./RVV!).
package powerpacker

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga PowerPacker files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "powerpacker" }
func (f *Format) Name() string         { return "Amiga PowerPacker" }
func (f *Format) Extensions() []string { return []string{"pp", "pp20"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	variant    string
	obfuscated bool
	isXPK      bool
	modeTable  [4]uint32
	rawSize    uint32
	startShift uint32
	dataStart  int
}

func isValidMagic(sig string) bool {
	switch sig {
	case "PP11", "PP20", "PX20", "CHFC", "DEN!", "DXS9", "H.D.", "RVV!":
		return true
	}
	return false
}

func isValidMode(mode uint32) bool {
	switch mode {
	case 0x09090909, 0x090a0a0a, 0x090a0b0b, 0x090a0c0c, 0x090a0c0d:
		return true
	}
	return false
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < 16 {
		return nil, fmt.Errorf("powerpacker: file too short")
	}
	var head [10]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	sig := string(head[0:4])
	if !isValidMagic(sig) {
		return nil, fmt.Errorf("powerpacker: invalid magic")
	}
	obf := sig == "PX20"
	if obf && size < 18 {
		return nil, fmt.Errorf("powerpacker: PX20 file too short")
	}
	modeOff := 4
	if obf {
		modeOff = 6
	}
	mode := binary.BigEndian.Uint32(head[modeOff : modeOff+4])
	if !isValidMode(mode) {
		return nil, fmt.Errorf("powerpacker: invalid efficiency mode 0x%08x", mode)
	}
	var tail [4]byte
	if _, err := r.ReadAt(tail[:], size-4); err != nil {
		return nil, err
	}
	tmp := binary.BigEndian.Uint32(tail[:])
	rawSize := tmp >> 8
	startShift := tmp & 0xff
	if rawSize == 0 || startShift >= 0x20 {
		return nil, fmt.Errorf("powerpacker: invalid trailer")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}
	// Stream body between header and 4-byte trailer must be a multiple of 4 bytes.
	hdrLen := int64(8)
	if obf {
		hdrLen = 10
	}
	if (size-4-hdrLen)%4 != 0 || size-4 <= hdrLen {
		return nil, fmt.Errorf("powerpacker: unaligned stream size")
	}

	var mt [4]uint32
	for i := 0; i < 4; i++ {
		mt[i] = mode >> 24
		mode <<= 8
	}
	return &header{
		variant:    sig,
		obfuscated: obf,
		modeTable:  mt,
		rawSize:    rawSize,
		startShift: startShift,
		dataStart:  int(size - 4),
	}, nil
}

func findKeyRound(in *cruncher.BackwardInput, br *cruncher.LSBBitReader, modeTable [4]uint32, rawSize uint32,
	keyBits, keyMask, outPos uint32, iterCount *uint32) (uint32, bool) {

	var inputOffset int
	var bufContent uint32
	var bufLength uint8
	var savedOutPos uint32
	var foundKey uint32
	found := false
	failed := false

	readBit := func() uint32 {
		if failed || found {
			return 0
		}
		bitPos := uint32(32) - uint32(br.BufLength())
		if bitPos == 32 {
			bitPos = 0
		}
		if bitPos == 0 && in.Offset() <= 10 {
			failed = true
			return 0
		}
		bit, err := br.ReadBitsBE32(1)
		if err != nil {
			failed = true
			return 0
		}
		if ((keyMask >> bitPos) & 1) != 0 {
			return bit ^ ((keyBits >> bitPos) & 1)
		}

		tmpOff := in.Offset()
		tmpContent := br.BufContent()
		tmpLen := br.BufLength()

		// Branch 0: assume key bit at bitPos is 0.
		_ = in.SetOffset(inputOffset)
		br.Reset(bufContent, bufLength)
		if k, ok := findKeyRound(in, br, modeTable, rawSize, keyBits, keyMask|(1<<bitPos), savedOutPos, iterCount); ok {
			foundKey = k
			found = true
			return 0
		}

		// Branch 1: key bit at bitPos is 1.
		_ = in.SetOffset(tmpOff)
		br.Reset(tmpContent, tmpLen)
		keyBits |= 1 << bitPos
		keyMask |= 1 << bitPos
		return bit ^ 1
	}

	readBits := func(count uint32) uint32 {
		if failed || found {
			return 0
		}
		var ret uint32
		for i := uint32(0); i < count; i++ {
			ret = (ret << 1) | readBit()
			if failed || found {
				return 0
			}
		}
		return ret
	}

	consumeBits := func(count uint32) {
		if failed || found {
			return
		}
		bl := uint32(br.BufLength())
		bits := count
		if bl < bits {
			bits = bl
		}
		if bits > 0 {
			if _, err := br.ReadBitsBE32(bits); err != nil {
				failed = true
				return
			}
		}
		count -= bits
		if count == 0 {
			return
		}
		bytesSkip := int((count >> 3) &^ 3)
		off := in.Offset()
		if off < bytesSkip+10 {
			failed = true
			return
		}
		_ = in.SetOffset(off - bytesSkip)
		count &= 0x1f
		if count == 0 {
			return
		}
		if in.Offset() <= 10 {
			failed = true
			return
		}
		if _, err := br.ReadBitsBE32(count); err != nil {
			failed = true
		}
	}

	for *iterCount < 1048576 && !found {
		inputOffset = in.Offset()
		bufContent = br.BufContent()
		bufLength = br.BufLength()
		savedOutPos = outPos

		if readBit() == 0 {
			if failed || found {
				break
			}
			count := uint32(1)
			for {
				tmp := readBits(2)
				if failed || found {
					break
				}
				count += tmp
				if tmp < 3 {
					break
				}
			}
			if count > outPos {
				failed = true
			}
			if failed || found {
				break
			}
			consumeBits(count * 8)
			outPos -= count
		}
		if outPos == 0 || failed || found {
			break
		}
		modeIdx := readBits(2)
		if failed || found {
			break
		}
		var count, dist uint32
		if modeIdx == 3 {
			b := readBit()
			if failed || found {
				break
			}
			distBits := uint32(7)
			if b != 0 {
				distBits = modeTable[modeIdx]
			}
			dist = readBits(distBits) + 1
			if failed || found {
				break
			}
			count = 5
			for {
				tmp := readBits(3)
				if failed || found {
					break
				}
				count += tmp
				if tmp < 7 {
					break
				}
			}
		} else {
			count = modeIdx + 2
			dist = readBits(modeTable[modeIdx]) + 1
		}
		if failed || found {
			break
		}
		if outPos+dist > rawSize || count > outPos {
			failed = true
			break
		}
		outPos -= count
		*iterCount++
	}

	if found {
		return foundKey, true
	}
	if failed {
		return 0, false
	}
	if keyMask == 0xffffffff {
		return keyBits, true
	}
	return 0, false
}

func recoverPX20Key(data []byte, h *header) (uint32, bool) {
	trySeed := func(keyBits, keyMask uint32) (uint32, bool) {
		in, err := cruncher.NewBackwardInput(data, 10, h.dataStart)
		if err != nil {
			return 0, false
		}
		br := cruncher.NewLSBBitReader(in)
		if _, err := br.ReadBitsBE32(h.startShift); err != nil {
			return 0, false
		}
		var iters uint32
		return findKeyRound(in, br, h.modeTable, h.rawSize, keyBits, keyMask, h.rawSize, &iters)
	}

	filler := binary.BigEndian.Uint32(data[h.dataStart-4 : h.dataStart])
	keyMask := uint32(1) << h.startShift
	keyBits := filler & keyMask

	if h.startShift > 0 {
		bitCount := h.startShift
		if bitCount > 3 {
			bitCount = 3
		}
		bitMask := ((uint32(1) << bitCount) - 1) << (h.startShift - bitCount)
		// Stack-pointer filler heuristic
		if k, ok := trySeed(keyBits|((filler^(uint32(3)<<(h.startShift-bitCount)))&bitMask), keyMask|bitMask); ok {
			return k, true
		}
		// Buffer-size alignment filler heuristic
		if k, ok := trySeed(keyBits|((filler^(cruncher.RotateBits(h.rawSize&7, 3)<<(h.startShift-bitCount)))&bitMask), keyMask|bitMask); ok {
			return k, true
		}
	}
	return trySeed(keyBits, keyMask)
}

func decode(data []byte, h *header) ([]byte, error) {
	var key uint32
	if h.obfuscated {
		var ok bool
		key, ok = recoverPX20Key(data, h)
		if !ok {
			return nil, fmt.Errorf("powerpacker: unable to recover PX20 key")
		}
	}

	startOff := 8
	if h.isXPK {
		startOff = 0
	} else if h.obfuscated {
		startOff = 10
	}
	in, err := cruncher.NewBackwardInput(data, startOff, h.dataStart)
	if err != nil {
		return nil, err
	}
	br := cruncher.NewLSBBitReader(in)
	readBits := func(count uint32) (uint32, error) {
		v, err := br.ReadBitsGeneric(count, func() (uint32, uint8, error) {
			w, err := in.ReadBE32()
			return w ^ key, 32, err
		})
		if err != nil {
			return 0, err
		}
		return cruncher.RotateBits(v, count), nil
	}

	if _, err := readBits(h.startShift); err != nil {
		return nil, err
	}
	raw, err := archiveutil.AllocOutput(int64(h.rawSize))
	if err != nil {
		return nil, err
	}
	out, err := cruncher.NewBackwardOutput(raw, 0, int(h.rawSize))
	if err != nil {
		return nil, err
	}

	for {
		flag, err := readBits(1)
		if err != nil {
			return nil, err
		}
		if flag == 0 {
			count := uint32(1)
			for {
				tmp, err := readBits(2)
				if err != nil {
					return nil, err
				}
				count += tmp
				if tmp < 3 {
					break
				}
			}
			for i := uint32(0); i < count; i++ {
				b, err := readBits(8)
				if err != nil {
					return nil, err
				}
				if err := out.WriteByte(byte(b)); err != nil {
					return nil, err
				}
			}
		}
		if out.EOF() {
			break
		}
		modeIdx, err := readBits(2)
		if err != nil {
			return nil, err
		}
		var count, dist uint32
		if modeIdx == 3 {
			b, err := readBits(1)
			if err != nil {
				return nil, err
			}
			distBits := uint32(7)
			if b != 0 {
				distBits = h.modeTable[modeIdx]
			}
			d, err := readBits(distBits)
			if err != nil {
				return nil, err
			}
			dist = d + 1
			count = 5
			for {
				tmp, err := readBits(3)
				if err != nil {
					return nil, err
				}
				count += tmp
				if tmp < 7 {
					break
				}
			}
		} else {
			count = modeIdx + 2
			d, err := readBits(h.modeTable[modeIdx])
			if err != nil {
				return nil, err
			}
			dist = d + 1
		}
		if err := out.Copy(int(dist), int(count)); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".pp20", ".pp"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    h.variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.rawSize),
		CompressedSize: size,
		Method:         h.variant,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	raw, err := decode(data, h)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         h.variant,
	}, bytes.NewReader(raw))
}

// DecodeXPKChunk decompresses a PowerPacker payload stored inside an XPK PWPK
// chunk into dst, caching the efficiency mode across chunks in *state.
func DecodeXPKChunk(chunk, dst []byte, state *any) error {
	if len(chunk) < 4 {
		return fmt.Errorf("powerpacker: XPK chunk too short")
	}
	dataStart := len(chunk) - 4
	var modeIdx uint32
	if *state != nil {
		var ok bool
		modeIdx, ok = (*state).(uint32)
		if !ok {
			return fmt.Errorf("powerpacker: invalid XPK state")
		}
	} else {
		modeIdx = binary.BigEndian.Uint32(chunk[dataStart : dataStart+4])
		if modeIdx > 4 {
			return fmt.Errorf("powerpacker: invalid XPK mode %d", modeIdx)
		}
		*state = modeIdx
		if dataStart < 4 {
			return fmt.Errorf("powerpacker: XPK chunk truncated")
		}
		dataStart -= 4
	}

	modeMap := [5]uint32{0x09090909, 0x090a0a0a, 0x090a0b0b, 0x090a0c0c, 0x090a0c0d}
	mode := modeMap[modeIdx]
	var mt [4]uint32
	for i := 0; i < 4; i++ {
		mt[i] = mode >> 24
		mode <<= 8
	}

	tmp := binary.BigEndian.Uint32(chunk[dataStart : dataStart+4])
	rawSize := tmp >> 8
	startShift := tmp & 0xff
	if rawSize == 0 || startShift >= 0x20 || int(rawSize) != len(dst) {
		return fmt.Errorf("powerpacker: invalid XPK trailer")
	}
	raw, err := decode(chunk, &header{
		variant:    "PWPK",
		isXPK:      true,
		modeTable:  mt,
		rawSize:    rawSize,
		startShift: startShift,
		dataStart:  dataStart,
	})
	if err != nil {
		return err
	}
	copy(dst, raw)
	return nil
}

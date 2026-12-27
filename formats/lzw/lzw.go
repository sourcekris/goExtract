package lzw

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	tabSize       = 4096
	noPred        = 0xFFFF
	crcBlockBytes = 1024
)

func init() {
	format.Register(&Format{})
}

// Format implements Kent Williams' 1985 LZWCOM (.lzw) decompression.
// LZWCOM uses a headerless 12-bit mid-square hashed LZW stream.
type Format struct{}

func (f *Format) ID() string           { return "lzw" }
func (f *Format) Name() string         { return "LZWCOM" }
func (f *Format) Extensions() []string { return []string{"lzw"} }
func (f *Format) Headerless() bool     { return true }

func (f *Format) Probe(_ io.ReaderAt, _ int64) format.ProbeResult {
	// LZWCOM produces a raw headerless bitstream.
	return format.ProbeResult{}
}

func (f *Format) List(_ io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	name := format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	return []format.Entry{
		{
			Name:           name,
			Size:           -1,
			CompressedSize: size,
			Method:         "LZWCOM (12-bit hashed LZW)",
		},
	}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	name := format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	sr := io.NewSectionReader(r, 0, size)
	dec := NewReader(sr)
	entry := format.Entry{
		Name:           name,
		Size:           -1,
		CompressedSize: size,
		Method:         "LZWCOM (12-bit hashed LZW)",
	}
	return sink.WriteEntry(entry, dec)
}

type tableEntry struct {
	used        bool
	next        uint16
	predecessor uint16
	follower    byte
}

// Reader decompresses an LZWCOM v1 stream without global state.
type Reader struct {
	br *bufio.Reader

	tab       [tabSize]tableEntry
	codeCount int
	oldCode   uint16
	finChar   byte

	hasNibble bool
	nibble    byte

	blkCount int
	blkCRC   uint16

	started bool
	done    bool
	err     error

	stack  [tabSize]byte
	outBuf []byte
}

// NewReader creates a new LZWCOM v1 stream decompressor.
func NewReader(r io.Reader) *Reader {
	d := &Reader{
		br:        bufio.NewReader(r),
		codeCount: tabSize - 256,
		outBuf:    make([]byte, 0, 4096),
	}
	d.initTable()
	return d
}

// midSquareHash implements Kent Williams' 16-bit DOS/CP/M mid-square hash:
// (pred + foll) wraps in 16-bit unsigned int before widening to 32-bit long.
func midSquareHash(pred uint16, foll byte) uint16 {
	local := uint64(uint16(pred+uint16(foll)) | 0x0800)
	sq := local * local
	return uint16((sq >> 6) & 0x0FFF)
}

func (d *Reader) initTable() {
	for i := 0; i <= 255; i++ {
		d.updTab(noPred, byte(i))
	}
}

func (d *Reader) insertHash(pred uint16, foll byte) (uint16, error) {
	local := midSquareHash(pred, foll)
	if !d.tab[local].used {
		return local, nil
	}

	// Walk to end of collision chain.
	for steps := 0; d.tab[local].next != 0; steps++ {
		if steps >= tabSize {
			return 0, errors.New("lzw: hash collision chain cycle")
		}
		local = d.tab[local].next
	}

	// Probe linearly starting at (local + 101) & 0x0FFF.
	temp := (local + 101) & 0x0FFF
	for steps := 0; d.tab[temp].used; steps++ {
		if steps >= tabSize {
			return 0, errors.New("lzw: dictionary full")
		}
		temp = (temp + 1) & 0x0FFF
	}

	d.tab[local].next = temp
	return temp, nil
}

func (d *Reader) updTab(pred uint16, foll byte) error {
	idx, err := d.insertHash(pred, foll)
	if err != nil {
		return err
	}
	d.tab[idx] = tableEntry{
		used:        true,
		next:        0,
		predecessor: pred,
		follower:    foll,
	}
	return nil
}

// readStreamByte reads the next compressed byte from LZWCOM's framed stream.
// COMMLZW.C writes a 2-byte little-endian CRC-16/ARC checksum after every
// 1,024 compressed bytes via putch/getch.
func (d *Reader) readStreamByte() (byte, error) {
	b, err := d.br.ReadByte()
	if err != nil {
		return 0, err
	}
	d.blkCRC = crc16.UpdateARC(d.blkCRC, []byte{b})
	d.blkCount++
	if d.blkCount == crcBlockBytes {
		d.blkCount = 0
		var crcBuf [2]byte
		n, rerr := io.ReadFull(d.br, crcBuf[:])
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && n == 0 {
				// Final nibble flushed by flushout() landed on an exact 1024-byte boundary without a trailing CRC.
				d.blkCRC = 0
				return b, nil
			}
			return 0, rerr
		}
		want := binary.LittleEndian.Uint16(crcBuf[:])
		if d.blkCRC != want {
			return 0, fmt.Errorf("lzw: block CRC-16 mismatch (got 0x%04x, want 0x%04x)", d.blkCRC, want)
		}
		d.blkCRC = 0
	}
	return b, nil
}

// readCode reads big-endian 12-bit codes (2 codes per 3 bytes).
func (d *Reader) readCode() (uint16, error) {
	if !d.hasNibble {
		b0, err := d.readStreamByte()
		if err != nil {
			return 0, err
		}
		b1, err := d.readStreamByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			return 0, err
		}
		code := (uint16(b0) << 4) | (uint16(b1) >> 4)
		d.nibble = b1 & 0x0F
		d.hasNibble = true
		return code, nil
	}

	b2, err := d.readStreamByte()
	if err != nil {
		return 0, err
	}
	code := (uint16(d.nibble) << 8) | uint16(b2)
	d.hasNibble = false
	return code, nil
}

func (d *Reader) Read(p []byte) (int, error) {
	for len(d.outBuf) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		if err := d.step(); err != nil {
			d.err = err
			if len(d.outBuf) > 0 {
				break
			}
			return 0, err
		}
	}

	n := copy(p, d.outBuf)
	d.outBuf = d.outBuf[n:]
	return n, nil
}

func (d *Reader) step() error {
	if !d.started {
		code, err := d.readCode()
		if err != nil {
			if errors.Is(err, io.EOF) {
				d.done = true
				return io.EOF
			}
			return err
		}
		if int(code) >= tabSize || !d.tab[code].used || d.tab[code].predecessor != noPred {
			return fmt.Errorf("lzw: invalid initial code 0x%03x", code)
		}
		d.oldCode = code
		d.finChar = d.tab[code].follower
		d.started = true
		d.outBuf = append(d.outBuf, d.finChar)
		return nil
	}

	inCode, err := d.readCode()
	if err != nil {
		if errors.Is(err, io.EOF) {
			d.done = true
			return io.EOF
		}
		return err
	}

	code := inCode
	unknown := false
	var lastChar byte
	if !d.tab[code].used {
		lastChar = d.finChar
		code = d.oldCode
		unknown = true
	}

	sp := 0
	for d.tab[code].predecessor != noPred {
		if sp >= tabSize {
			return errors.New("lzw: decode stack overflow (corrupt stream)")
		}
		d.stack[sp] = d.tab[code].follower
		sp++
		code = d.tab[code].predecessor
		if int(code) >= tabSize || !d.tab[code].used {
			return fmt.Errorf("lzw: corrupt predecessor code 0x%03x", code)
		}
	}

	d.finChar = d.tab[code].follower
	d.outBuf = append(d.outBuf, d.finChar)
	for sp > 0 {
		sp--
		d.outBuf = append(d.outBuf, d.stack[sp])
	}
	if unknown {
		d.finChar = lastChar
		d.outBuf = append(d.outBuf, d.finChar)
	}

	if d.codeCount > 0 {
		if err := d.updTab(d.oldCode, d.finChar); err != nil {
			return err
		}
		d.codeCount--
	}
	d.oldCode = inCode
	return nil
}

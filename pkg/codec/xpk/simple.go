package xpk

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
)

func init() {
	RegisterSubCodec("NONE", decNONE)
	RegisterSubCodec("DLTA", decDLTA)
	RegisterSubCodec("RLEN", decRLEN)
	RegisterSubCodec("FRLE", decFRLE)
	RegisterSubCodec("CBR0", decCBR0)
	RegisterSubCodec("CBR1", decCBR0)
	RegisterSubCodec("FBR2", decFBR2)
	RegisterSubCodec("GZIP", decGZIP)
	RegisterSubCodec("BZP2", decBZP2)
	RegisterSubCodec("CYB2", decCYB2)
}

func decNONE(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) != len(dst) {
		return cruncher.ErrDecompress
	}
	copy(dst, chunk)
	return nil
}

func decDLTA(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) != len(dst) {
		return cruncher.ErrDecompress
	}
	copy(dst, chunk)
	archiveutil.UndoDelta(dst, 1)
	return nil
}

func decRLEN(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		cnt, err := in.ReadByte()
		if err != nil {
			return err
		}
		if cnt < 128 {
			if cnt == 0 {
				return cruncher.ErrDecompress
			}
			for i := 0; i < int(cnt); i++ {
				b, err := in.ReadByte()
				if err != nil {
					return err
				}
				if err := out.WriteByte(b); err != nil {
					return err
				}
			}
		} else {
			rep := 256 - int(cnt)
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			for i := 0; i < rep; i++ {
				if err := out.WriteByte(ch); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decFRLE(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	countMod := func(c uint32) int {
		return int((32 - (c & 0x1f)) + (c & 0x60))
	}
	for !out.EOF() {
		b, err := in.ReadByte()
		if err != nil {
			return err
		}
		if b < 128 {
			cnt := countMod(uint32(b))
			for i := 0; i < cnt; i++ {
				v, err := in.ReadByte()
				if err != nil {
					return err
				}
				if err := out.WriteByte(v); err != nil {
					return err
				}
			}
		} else {
			cnt := countMod(uint32(b)) + 1
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			for i := 0; i < cnt; i++ {
				if err := out.WriteByte(ch); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decCBR0(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		b, err := in.ReadByte()
		if err != nil {
			return err
		}
		if b < 128 {
			cnt := int(b) + 1
			for i := 0; i < cnt; i++ {
				v, err := in.ReadByte()
				if err != nil {
					return err
				}
				if err := out.WriteByte(v); err != nil {
					return err
				}
			}
		} else {
			cnt := 257 - int(b)
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			for i := 0; i < cnt; i++ {
				if err := out.WriteByte(ch); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decFBR2(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	mode, err := in.ReadByte()
	if err != nil {
		return err
	}
	for !out.EOF() {
		doCopy := false
		var cnt uint32
		switch mode {
		case 33:
			v, err := in.ReadBE32()
			if err != nil {
				return err
			}
			cnt = v
			if cnt >= 0x80000000 {
				doCopy = true
				cnt = 0 - cnt
			}
		case 67:
			v, err := in.ReadBE16()
			if err != nil {
				return err
			}
			cnt = uint32(v)
			if cnt >= 0x8000 {
				doCopy = true
				cnt = 0x10000 - cnt
			}
		case 100:
			v, err := in.ReadByte()
			if err != nil {
				return err
			}
			cnt = uint32(v)
			if cnt >= 0x80 {
				doCopy = true
				cnt = 0x100 - cnt
			}
		default:
			return cruncher.ErrDecompress
		}
		cnt++
		if doCopy {
			for i := uint32(0); i < cnt; i++ {
				v, err := in.ReadByte()
				if err != nil {
					return err
				}
				if err := out.WriteByte(v); err != nil {
					return err
				}
			}
		} else {
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			for i := uint32(0); i < cnt; i++ {
				if err := out.WriteByte(ch); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decGZIP(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	// XPK-GZIP chunks are either zlib-wrapped or raw DEFLATE streams.
	if len(chunk) >= 6 && (chunk[0]&0x0f) == 8 && (chunk[0]&0xf0) <= 0x70 &&
		((uint16(chunk[0])<<8)|uint16(chunk[1]))%31 == 0 {
		zr, err := zlib.NewReader(bytes.NewReader(chunk))
		if err == nil {
			defer zr.Close()
			raw, err := io.ReadAll(io.LimitReader(zr, int64(len(dst))+1))
			if err == nil && len(raw) == len(dst) {
				copy(dst, raw)
				return nil
			}
		}
	}
	fr := flate.NewReader(bytes.NewReader(chunk))
	defer fr.Close()
	raw, err := io.ReadAll(io.LimitReader(fr, int64(len(dst))+1))
	if err != nil {
		return err
	}
	if len(raw) != len(dst) {
		return fmt.Errorf("xpk: GZIP size mismatch (%d != %d)", len(raw), len(dst))
	}
	copy(dst, raw)
	return nil
}

func decBZP2(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	br := bzip2.NewReader(bytes.NewReader(chunk))
	raw, err := io.ReadAll(io.LimitReader(br, int64(len(dst))+1))
	if err != nil {
		return err
	}
	if len(raw) != len(dst) {
		return fmt.Errorf("xpk: BZP2 size mismatch (%d != %d)", len(raw), len(dst))
	}
	copy(dst, raw)
	return nil
}

func decCYB2(_ string, chunk, dst, prev []byte, _ *any, recursion int) error {
	if len(chunk) <= 10 {
		return cruncher.ErrDecompress
	}
	subType := string(chunk[0:4])
	_ = binary.BigEndian.Uint32(chunk[0:4])
	var subState any
	return decodeSubChunk(subType, chunk[10:], dst, prev, &subState, recursion+1)
}

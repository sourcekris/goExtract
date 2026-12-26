// Package applesd provides shared RFC 1740 AppleSingle and AppleDouble header
// parsing for Classic Macintosh container formats.
package applesd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
)

const (
	MagicSingleBE uint32 = 0x00051600
	MagicSingleLE uint32 = 0x00160500
	MagicDoubleBE uint32 = 0x00051607
	MagicDoubleLE uint32 = 0x07160500

	EntryDataFork   uint32 = 1
	EntryRsrcFork   uint32 = 2
	EntryRealName   uint32 = 3
	EntryComment    uint32 = 4
	EntryDates      uint32 = 8
	EntryFinderInfo uint32 = 9
)

// Fork describes a raw byte slice inside an AppleSingle/AppleDouble container.
type Fork struct {
	ID     uint32
	Offset int64
	Length int64
}

// Container holds the parsed RFC 1740 header and entry descriptors.
type Container struct {
	Version    string
	Name       string
	ModTime    time.Time
	DataFork   *Fork
	RsrcFork   *Fork
	Comment    *Fork
	FinderInfo *Fork
}

func readAppleString(r io.ReaderAt, off, length int64) string {
	if length <= 0 || length > 1024 {
		return ""
	}
	nb := make([]byte, int(length))
	if _, err := r.ReadAt(nb, off); err != nil {
		return ""
	}
	if nb[0] == 0 {
		return ""
	}
	// Handle occasional Pascal-prefixed strings (per deark applesd.c).
	if length <= 256 && nb[0] < 32 && 1+int64(nb[0]) <= length {
		nb = nb[1 : 1+int64(nb[0])]
	} else if nul := bytes.IndexByte(nb, 0); nul >= 0 {
		nb = nb[:nul]
	}
	return strings.TrimSpace(string(nb))
}

// Parse parses an RFC 1740 AppleSingle (magicBE=MagicSingleBE, magicLE=MagicSingleLE)
// or AppleDouble (magicBE=MagicDoubleBE, magicLE=MagicDoubleLE) container.
func Parse(r io.ReaderAt, size int64, magicBE, magicLE uint32, label string) (*Container, error) {
	if size < 26 {
		return nil, fmt.Errorf("%s: file too small (%d bytes)", label, size)
	}
	var hdr [26]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}

	rawMagic := binary.BigEndian.Uint32(hdr[0:4])
	var bo binary.ByteOrder
	switch rawMagic {
	case magicBE:
		bo = binary.BigEndian
	case magicLE:
		bo = binary.LittleEndian
	default:
		return nil, fmt.Errorf("%s: invalid magic 0x%08x", label, rawMagic)
	}

	ver := bo.Uint32(hdr[4:8])
	var verStr string
	switch ver {
	case 0x00010000:
		verStr = "v1"
	case 0x00020000:
		verStr = "v2"
	default:
		return nil, fmt.Errorf("%s: unsupported version 0x%08x", label, ver)
	}

	numEntries := int(bo.Uint16(hdr[24:26]))
	if numEntries == 0 || int64(26+numEntries*12) > size {
		return nil, fmt.Errorf("%s: invalid entry count %d", label, numEntries)
	}

	descBuf := make([]byte, numEntries*12)
	if _, err := r.ReadAt(descBuf, 26); err != nil {
		return nil, err
	}

	res := &Container{Version: verStr}
	for i := 0; i < numEntries; i++ {
		rec := descBuf[i*12 : (i+1)*12]
		id := bo.Uint32(rec[0:4])
		off := int64(bo.Uint32(rec[4:8]))
		length := int64(bo.Uint32(rec[8:12]))
		if off < 0 || length < 0 || off+length > size {
			return nil, fmt.Errorf("%s: entry id %d out of bounds", label, id)
		}

		switch id {
		case EntryDataFork:
			fk := Fork{ID: id, Offset: off, Length: length}
			res.DataFork = &fk
		case EntryRsrcFork:
			fk := Fork{ID: id, Offset: off, Length: length}
			res.RsrcFork = &fk
		case EntryRealName:
			if s := readAppleString(r, off, length); s != "" {
				res.Name = s
			}
		case EntryComment:
			fk := Fork{ID: id, Offset: off, Length: length}
			res.Comment = &fk
		case EntryDates:
			if length >= 8 {
				var db [8]byte
				if _, err := r.ReadAt(db[:], off); err == nil {
					modSec := int32(binary.BigEndian.Uint32(db[4:8]))
					res.ModTime = archtime.FromApple2000(modSec)
				}
			}
		case EntryFinderInfo:
			fk := Fork{ID: id, Offset: off, Length: length}
			res.FinderInfo = &fk
		}
	}
	return res, nil
}

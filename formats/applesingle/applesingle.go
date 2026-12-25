package applesingle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicSingleBE uint32 = 0x00051600
	magicSingleLE uint32 = 0x00160500

	entryDataFork = 1
	entryRealName = 3
	entryDates    = 8
)

var appleEpoch2000 = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func init() {
	format.Register(&Format{})
}

// Format implements RFC 1740 AppleSingle (.as) extraction.
type Format struct{}

func (f *Format) ID() string           { return "applesingle" }
func (f *Format) Name() string         { return "AppleSingle" }
func (f *Format) Extensions() []string { return []string{"as"} }
func (f *Format) Headerless() bool     { return false }

type parsedAppleSingle struct {
	name       string
	dataOffset int64
	dataLen    int64
	hasData    bool
	modTime    time.Time
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseArchive(r io.ReaderAt, size int64) (*parsedAppleSingle, error) {
	if size < 26 {
		return nil, fmt.Errorf("applesingle: file too small (%d bytes)", size)
	}
	var hdr [26]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}

	rawMagic := binary.BigEndian.Uint32(hdr[0:4])
	var bo binary.ByteOrder
	switch rawMagic {
	case magicSingleBE:
		bo = binary.BigEndian
	case magicSingleLE:
		bo = binary.LittleEndian
	default:
		return nil, fmt.Errorf("applesingle: invalid magic 0x%08x", rawMagic)
	}

	ver := bo.Uint32(hdr[4:8])
	if ver != 0x00010000 && ver != 0x00020000 {
		return nil, fmt.Errorf("applesingle: unsupported version 0x%08x", ver)
	}

	numEntries := int(bo.Uint16(hdr[24:26]))
	if numEntries == 0 || int64(26+numEntries*12) > size {
		return nil, fmt.Errorf("applesingle: invalid entry count %d", numEntries)
	}

	descBuf := make([]byte, numEntries*12)
	if _, err := r.ReadAt(descBuf, 26); err != nil {
		return nil, err
	}

	res := &parsedAppleSingle{}
	for i := 0; i < numEntries; i++ {
		rec := descBuf[i*12 : (i+1)*12]
		id := bo.Uint32(rec[0:4])
		off := int64(bo.Uint32(rec[4:8]))
		length := int64(bo.Uint32(rec[8:12]))
		if off < 0 || length < 0 || off+length > size {
			return nil, fmt.Errorf("applesingle: entry id %d out of bounds", id)
		}

		switch id {
		case entryDataFork:
			res.dataOffset = off
			res.dataLen = length
			res.hasData = true
		case entryRealName:
			if length > 0 && length <= 1024 {
				nb := make([]byte, length)
				if _, err := r.ReadAt(nb, off); err == nil {
					res.name = string(bytes.TrimRight(nb, "\x00"))
				}
			}
		case entryDates:
			if length >= 8 {
				var db [8]byte
				if _, err := r.ReadAt(db[:], off); err == nil {
					modSec := int32(binary.BigEndian.Uint32(db[4:8]))
					res.modTime = appleEpoch2000.Add(time.Duration(modSec) * time.Second)
				}
			}
		}
	}

	if !res.hasData {
		return nil, fmt.Errorf("applesingle: no data fork entry found")
	}
	return res, nil
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	p, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	name := p.name
	if name == "" {
		name = format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	}
	return []format.Entry{{
		Name:           name,
		Size:           p.dataLen,
		CompressedSize: p.dataLen,
		ModTime:        p.modTime,
		Method:         "Store",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	p, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	name := p.name
	if name == "" {
		name = format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	}
	entry := format.Entry{
		Name:           name,
		Size:           p.dataLen,
		CompressedSize: p.dataLen,
		ModTime:        p.modTime,
		Method:         "Store",
	}
	return sink.WriteEntry(entry, io.NewSectionReader(r, p.dataOffset, p.dataLen))
}

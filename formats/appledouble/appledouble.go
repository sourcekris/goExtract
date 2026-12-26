package appledouble

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicDoubleBE uint32 = 0x00051607
	magicDoubleLE uint32 = 0x07160500

	entryDataFork   = 1
	entryRsrcFork   = 2
	entryRealName   = 3
	entryComment    = 4
	entryDates      = 8
	entryFinderInfo = 9
)

var appleEpoch2000 = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func init() {
	format.Register(&Format{})
}

// Format implements RFC 1740 AppleDouble (._* / .adf) companion header extraction,
// extracting embedded resource forks, comments, and Finder metadata.
type Format struct{}

func (f *Format) ID() string           { return "appledouble" }
func (f *Format) Name() string         { return "AppleDouble" }
func (f *Format) Extensions() []string { return []string{"adf"} }
func (f *Format) Headerless() bool     { return false }

type adFork struct {
	suffix string
	method string
	offset int64
	length int64
}

type parsedAppleDouble struct {
	version    string
	name       string
	modTime    time.Time
	forks      []adFork
	finderInfo *adFork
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
		nb = nb[1 : 1+int(nb[0])]
	} else if nul := bytes.IndexByte(nb, 0); nul >= 0 {
		nb = nb[:nul]
	}
	return strings.TrimSpace(string(nb))
}

func parseArchive(r io.ReaderAt, size int64) (*parsedAppleDouble, error) {
	if size < 26 {
		return nil, fmt.Errorf("appledouble: file too small (%d bytes)", size)
	}
	var hdr [26]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}

	rawMagic := binary.BigEndian.Uint32(hdr[0:4])
	var bo binary.ByteOrder
	switch rawMagic {
	case magicDoubleBE:
		bo = binary.BigEndian
	case magicDoubleLE:
		bo = binary.LittleEndian
	default:
		return nil, fmt.Errorf("appledouble: invalid magic 0x%08x", rawMagic)
	}

	ver := bo.Uint32(hdr[4:8])
	var verStr string
	switch ver {
	case 0x00010000:
		verStr = "v1"
	case 0x00020000:
		verStr = "v2"
	default:
		return nil, fmt.Errorf("appledouble: unsupported version 0x%08x", ver)
	}

	numEntries := int(bo.Uint16(hdr[24:26]))
	if numEntries == 0 || int64(26+numEntries*12) > size {
		return nil, fmt.Errorf("appledouble: invalid entry count %d", numEntries)
	}

	descBuf := make([]byte, numEntries*12)
	if _, err := r.ReadAt(descBuf, 26); err != nil {
		return nil, err
	}

	res := &parsedAppleDouble{version: verStr}
	for i := 0; i < numEntries; i++ {
		rec := descBuf[i*12 : (i+1)*12]
		id := bo.Uint32(rec[0:4])
		off := int64(bo.Uint32(rec[4:8]))
		length := int64(bo.Uint32(rec[8:12]))
		if off < 0 || length < 0 || off+length > size {
			return nil, fmt.Errorf("appledouble: entry id %d out of bounds", id)
		}

		switch id {
		case entryDataFork:
			if length > 0 {
				res.forks = append(res.forks, adFork{
					suffix: "",
					method: "Store (data)",
					offset: off,
					length: length,
				})
			}
		case entryRsrcFork:
			if length > 0 {
				res.forks = append(res.forks, adFork{
					suffix: ".rsrc",
					method: "Store (rsrc)",
					offset: off,
					length: length,
				})
			}
		case entryRealName:
			if s := readAppleString(r, off, length); s != "" {
				res.name = s
			}
		case entryComment:
			if length > 0 {
				res.forks = append(res.forks, adFork{
					suffix: ".comment",
					method: "Store (comment)",
					offset: off,
					length: length,
				})
			}
		case entryDates:
			if length >= 8 {
				var db [8]byte
				if _, err := r.ReadAt(db[:], off); err == nil {
					modSec := int32(binary.BigEndian.Uint32(db[4:8]))
					if modSec != -0x80000000 {
						res.modTime = appleEpoch2000.Add(time.Duration(modSec) * time.Second)
					}
				}
			}
		case entryFinderInfo:
			if length > 0 {
				fi := adFork{
					suffix: ".finderinfo",
					method: "Store (FinderInfo)",
					offset: off,
					length: length,
				}
				res.finderInfo = &fi
			}
		}
	}

	if len(res.forks) == 0 && res.finderInfo != nil {
		res.forks = append(res.forks, *res.finderInfo)
	}
	if len(res.forks) == 0 {
		return nil, fmt.Errorf("appledouble: no extractable forks found")
	}
	return res, nil
}

func baseName(p *parsedAppleDouble, origName string, exts []string) string {
	if p.name != "" {
		return p.name
	}
	if strings.HasPrefix(origName, "._") && len(origName) > 2 {
		return origName[2:]
	}
	return format.DeriveSingleFileName(origName, exts)
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	p, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    p.version,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	p, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	base := baseName(p, opts.OriginalName, f.Extensions())
	out := make([]format.Entry, len(p.forks))
	for i, fk := range p.forks {
		out[i] = format.Entry{
			Name:           base + fk.suffix,
			Size:           fk.length,
			CompressedSize: fk.length,
			ModTime:        p.modTime,
			Method:         fk.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	p, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	base := baseName(p, opts.OriginalName, f.Extensions())
	for _, fk := range p.forks {
		if _, err := archiveutil.CheckOutputSize(fk.length, 0); err != nil {
			return fmt.Errorf("appledouble: %w", err)
		}
		entry := format.Entry{
			Name:           base + fk.suffix,
			Size:           fk.length,
			CompressedSize: fk.length,
			ModTime:        p.modTime,
			Method:         fk.method,
		}
		if err := sink.WriteEntry(entry, io.NewSectionReader(r, fk.offset, fk.length)); err != nil {
			return err
		}
	}
	return nil
}

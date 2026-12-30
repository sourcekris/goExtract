// Package aldus implements extraction for Aldus Installer compressed files:
// "ALDUS LZW   1.00" (segmented 12-bit MSB-first TIFF-style LZW) and
// "ALDUS PKZP  2.00" (segmented PKWARE DCL Implode), supporting both data
// and Macintosh resource forks.
package aldus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const maxSegments = 2048

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Aldus LZW / PKZP installer files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "aldus" }
func (f *Format) Name() string         { return "Aldus Installer Archive" }
func (f *Format) Extensions() []string { return []string{"al_", "ft_", "dl_", "hl_", "pm_", "tx_"} }
func (f *Format) Headerless() bool     { return false }

type segData struct {
	cmprPos int64
	cmprLen int64
	origLen int64
}

type forkData struct {
	exists      bool
	isRsrc      bool
	origLen     int64
	cmprLenSum  int64
	segs        []segData
	nextForkPos int64
}

type archive struct {
	fmtCode      int // 1 = LZW, 2 = PKZP
	fileName     string
	modTime      time.Time
	totalOrigLen int64
	dfork        forkData
	rfork        forkData
}

func readFork(r io.ReaderAt, size int64, forkPos int64, isRsrc bool, totalOrig int64) (forkData, bool, error) {
	if forkPos < 100 || forkPos+22 > size {
		return forkData{}, false, fmt.Errorf("aldus: truncated fork header at %d", forkPos)
	}
	var hdr [22]byte
	if _, err := r.ReadAt(hdr[:], forkPos); err != nil {
		return forkData{}, false, err
	}
	segTabOff := int64(binary.BigEndian.Uint16(hdr[0:2]))
	nomSegSize := int64(binary.BigEndian.Uint16(hdr[2:4]))
	lastSegOrig := int64(binary.BigEndian.Uint16(hdr[4:6]))
	nsegs := int64(binary.BigEndian.Uint32(hdr[6:10]))
	dataAreaPos := int64(binary.BigEndian.Uint32(hdr[14:18]))
	nextForkPos := int64(binary.BigEndian.Uint32(hdr[18:22]))

	if nomSegSize < 1 || nsegs < 1 || nsegs > maxSegments {
		return forkData{}, false, fmt.Errorf("aldus: invalid fork geometry (nom=%d nsegs=%d)", nomSegSize, nsegs)
	}
	origLen := nomSegSize*(nsegs-1) + lastSegOrig
	tabPos := forkPos + segTabOff
	if tabPos < forkPos+22 || tabPos+nsegs*2 > size {
		return forkData{}, false, fmt.Errorf("aldus: segment table out of bounds")
	}
	tabBuf, err := archiveutil.ReadSlice(r, size, tabPos, nsegs*2)
	if err != nil {
		return forkData{}, false, err
	}

	fk := forkData{
		exists:      true,
		isRsrc:      isRsrc,
		origLen:     origLen,
		segs:        make([]segData, nsegs),
		nextForkPos: nextForkPos,
	}
	curPos := dataAreaPos
	rem := origLen
	for i := int64(0); i < nsegs; i++ {
		cLen := int64(binary.BigEndian.Uint16(tabBuf[i*2 : i*2+2]))
		if curPos < 0 || curPos+cLen > size {
			return forkData{}, false, fmt.Errorf("aldus: segment %d out of bounds", i)
		}
		uLen := nomSegSize
		if uLen > rem {
			uLen = rem
		}
		rem -= uLen
		fk.segs[i] = segData{cmprPos: curPos, cmprLen: cLen, origLen: uLen}
		fk.cmprLenSum += cLen
		curPos += cLen
	}
	hasRsrc := !isRsrc && totalOrig > origLen && nextForkPos > forkPos && nextForkPos < size
	return fk, hasRsrc, nil
}

func parseArchive(r io.ReaderAt, size int64) (*archive, error) {
	if size < 122 {
		return nil, fmt.Errorf("aldus: file too short")
	}
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:6]) != "ALDUS " {
		return nil, fmt.Errorf("aldus: invalid magic")
	}
	var fmtCode int
	switch {
	case string(hdr[6:14]) == "LZW   1.":
		fmtCode = 1
	case string(hdr[6:14]) == "PKZP  2.":
		fmtCode = 2
	default:
		return nil, fmt.Errorf("aldus: unsupported variant %q", string(hdr[6:14]))
	}

	fork1Pos := int64(binary.BigEndian.Uint16(hdr[16:18]))
	fork1Pos32 := int64(binary.BigEndian.Uint32(hdr[78:82]))
	if fork1Pos < 100 || fork1Pos != fork1Pos32 {
		return nil, fmt.Errorf("aldus: invalid fork offset %d/%d", fork1Pos, fork1Pos32)
	}
	if fmtCode == 2 && hdr[98] != 0 {
		return nil, fmt.Errorf("aldus: fragmented PKZP archives are not supported")
	}

	rawName := hdr[18:50]
	if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
		rawName = rawName[:nul]
	}
	fname, err := archiveutil.CleanName(rawName)
	if err != nil || fname == "" {
		fname = "output.bin"
	}

	totalOrig := int64(binary.BigEndian.Uint32(hdr[50:54]))
	has4CC := fmtCode == 1 && hdr[60] != 0 && hdr[64] != 0

	var modTime time.Time
	switch {
	case fmtCode == 2:
		const excelEpoch = int64(86400) * (70*365 + 17 + 2)
		n := int64(binary.LittleEndian.Uint32(hdr[54:58])) - excelEpoch
		if n > 0 {
			modTime = time.Unix(n, 0).UTC()
		}
	case fmtCode == 1 && !has4CC:
		n := int64(int32(binary.LittleEndian.Uint32(hdr[54:58])))
		if n > 0 {
			modTime = time.Unix(n, 0).UTC()
		}
	case fmtCode == 1 && has4CC:
		const macEpochOffset = 2082844800
		n := binary.BigEndian.Uint32(hdr[68:72])
		if n > macEpochOffset {
			modTime = time.Unix(int64(n-macEpochOffset), 0).UTC()
		}
	}

	a := &archive{
		fmtCode:      fmtCode,
		fileName:     fname,
		modTime:      modTime,
		totalOrigLen: totalOrig,
	}

	noDFork := fmtCode == 1 && hdr[82] != 0
	if noDFork {
		fk, _, err := readFork(r, size, fork1Pos, true, totalOrig)
		if err != nil {
			return nil, err
		}
		a.rfork = fk
	} else {
		fk, hasRsrc, err := readFork(r, size, fork1Pos, false, totalOrig)
		if err != nil {
			return nil, err
		}
		a.dfork = fk
		if hasRsrc {
			rfk, _, err := readFork(r, size, fk.nextForkPos, true, totalOrig)
			if err != nil {
				return nil, err
			}
			a.rfork = rfk
		}
	}
	return a, nil
}

func decompressFork(r io.ReaderAt, fmtCode int, fk *forkData) ([]byte, error) {
	if _, err := archiveutil.CheckOutputSize(fk.origLen, 0); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if fk.origLen > 0 {
		out.Grow(int(fk.origLen))
	}
	for i, seg := range fk.segs {
		sr := io.NewSectionReader(r, seg.cmprPos, seg.cmprLen)
		before := out.Len()
		if fmtCode == 1 {
			// Aldus LZW uses 12-bit MSB-first TIFF-style LZW (Clear=256, Stop=257, EarlyChange=true).
			cfg := lzwstd.Config{
				LSB:          false,
				MinBits:      9,
				MaxBits:      12,
				ClearCode:    256,
				StopCode:     257,
				FirstDynCode: 258,
				EarlyChange:  true,
				ExpectedLen:  seg.origLen,
			}
			if err := lzwstd.Decode(sr, &out, cfg); err != nil {
				return nil, fmt.Errorf("aldus: lzw seg %d: %w", i, err)
			}
		} else {
			dr, err := dcl.NewReader(sr)
			if err != nil {
				return nil, fmt.Errorf("aldus: pkzp seg %d: %w", i, err)
			}
			_, err = io.Copy(&out, io.LimitReader(dr, seg.origLen+1))
			_ = dr.Close()
			if err != nil {
				return nil, fmt.Errorf("aldus: pkzp seg %d: %w", i, err)
			}
		}
		got := int64(out.Len() - before)
		if got != seg.origLen {
			return nil, fmt.Errorf("aldus: seg %d size mismatch (got %d, want %d)", i, got, seg.origLen)
		}
	}
	return out.Bytes(), nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	a, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "LZW"
	if a.fmtCode == 2 {
		variant = "PKZP"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	a, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	meth := "Aldus-LZW"
	if a.fmtCode == 2 {
		meth = "Aldus-PKZP"
	}
	var entries []format.Entry
	if a.dfork.exists {
		entries = append(entries, format.Entry{
			Name:           a.fileName,
			Size:           a.dfork.origLen,
			CompressedSize: a.dfork.cmprLenSum,
			ModTime:        a.modTime,
			Method:         meth,
		})
	}
	if a.rfork.exists {
		name := a.fileName + ".rsrc"
		if !a.dfork.exists {
			name = a.fileName
		}
		entries = append(entries, format.Entry{
			Name:           name,
			Size:           a.rfork.origLen,
			CompressedSize: a.rfork.cmprLenSum,
			ModTime:        a.modTime,
			Method:         meth,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	a, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	meth := "Aldus-LZW"
	if a.fmtCode == 2 {
		meth = "Aldus-PKZP"
	}
	if a.dfork.exists {
		raw, err := decompressFork(r, a.fmtCode, &a.dfork)
		if err != nil {
			return err
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           a.fileName,
			Size:           int64(len(raw)),
			CompressedSize: a.dfork.cmprLenSum,
			ModTime:        a.modTime,
			Method:         meth,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	if a.rfork.exists {
		raw, err := decompressFork(r, a.fmtCode, &a.rfork)
		if err != nil {
			return err
		}
		name := a.fileName + ".rsrc"
		if !a.dfork.exists {
			name = a.fileName
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           name,
			Size:           int64(len(raw)),
			CompressedSize: a.rfork.cmprLenSum,
			ModTime:        a.modTime,
			Method:         meth,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}

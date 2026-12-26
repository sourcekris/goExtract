package nufx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/formats/gsarc"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

var (
	nufxMasterMagic = []byte{0x4E, 0xF5, 0x46, 0xE9, 0x6C, 0xE5} // "NuFile" alternating high bits
	nufxRecordMagic = []byte{0x4E, 0xF5, 0x46, 0xD8}             // "NuFX" alternating high bits
)

const (
	masterHeaderSize    = 48
	maxThreadsPerRecord = 16
	maxRecords          = 65535
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Apple II NuFX / ShrinkIt (.shk, .sdk)
// archives, supporting Store (0), Squeeze (1), ShrinkIt LZW/1 (2), ShrinkIt
// LZW/2 (3), and 12/16-bit Unix compress (4/5) across data forks, resource
// forks, and disk image threads.
type Format struct{}

func (f *Format) ID() string           { return "nufx" }
func (f *Format) Name() string         { return "NuFX / ShrinkIt" }
func (f *Format) Extensions() []string { return []string{"shk", "sdk"} }
func (f *Format) Headerless() bool     { return false }

type nufxThread struct {
	class      uint16
	method     uint16
	kind       uint16
	crc16      uint16
	checkCRC   bool
	origLen    int64
	compLen    int64
	dataOffset int64
}

type nufxEntry struct {
	name    string
	modTime time.Time
	thread  nufxThread
	suffix  string
	kindTag string
}

func methodName(m uint16) string {
	switch m {
	case 0:
		return "Store"
	case 1:
		return "Squeeze"
	case 2:
		return "ShrinkIt LZW/1"
	case 3:
		return "ShrinkIt LZW/2"
	case 4:
		return "Compress-12"
	case 5:
		return "Compress-16"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func parseNuFXTime(b []byte) time.Time {
	if len(b) < 8 {
		return time.Time{}
	}
	sec := int(b[0])
	min := int(b[1])
	hour := int(b[2])
	yr := 1900 + int(b[3])
	day := 1 + int(b[4])
	mon := time.Month(1 + int(b[5]))
	if b[3] == 0 || mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(yr, mon, day, hour, min, sec, 0, time.UTC)
}

func cleanNuFXFilename(raw []byte, filesysID uint16, sep byte) string {
	b := make([]byte, len(raw))
	for i, c := range raw {
		if filesysID == 1 {
			c &= 0x7F
		}
		b[i] = c
	}
	s := string(bytes.TrimRight(b, "\x00"))
	if sep != 0 && sep != '/' {
		s = strings.ReplaceAll(s, string(sep), "/")
	}
	s = strings.TrimLeft(s, "/")
	s = strings.TrimSpace(s)
	return s
}

func parseArchive(r io.ReaderAt, size int64) (masterVer uint16, entries []nufxEntry, err error) {
	if size < masterHeaderSize {
		return 0, nil, errors.New("nufx: file too small")
	}
	var mhdr [masterHeaderSize]byte
	if _, err := r.ReadAt(mhdr[:], 0); err != nil {
		return 0, nil, err
	}
	if !bytes.Equal(mhdr[0:6], nufxMasterMagic) {
		return 0, nil, errors.New("nufx: invalid master magic")
	}
	wantMasterCRC := binary.LittleEndian.Uint16(mhdr[6:8])
	if got := crc16.ChecksumXMODEM(mhdr[8:48]); got != wantMasterCRC {
		return 0, nil, fmt.Errorf("nufx: master header CRC-16 mismatch (expected %04X, got %04X)", wantMasterCRC, got)
	}

	totalRecords := binary.LittleEndian.Uint32(mhdr[8:12])
	if totalRecords > maxRecords {
		return 0, nil, fmt.Errorf("nufx: record count %d exceeds limit", totalRecords)
	}
	masterVer = binary.LittleEndian.Uint16(mhdr[28:30])
	masterEOF := size
	if masterVer >= 1 {
		meof := int64(binary.LittleEndian.Uint32(mhdr[38:42]))
		if meof > size {
			return 0, nil, fmt.Errorf("nufx: master EOF %d exceeds file size %d", meof, size)
		}
		if meof >= masterHeaderSize {
			masterEOF = meof
		}
	}

	pos := int64(masterHeaderSize)
	for recIdx := uint32(0); recIdx < totalRecords; recIdx++ {
		if pos >= masterEOF {
			break
		}
		if pos+58 > masterEOF {
			return 0, nil, fmt.Errorf("nufx: record #%d truncated header", recIdx)
		}
		var fixed [58]byte
		if _, err := r.ReadAt(fixed[:], pos); err != nil {
			return 0, nil, err
		}
		if !bytes.Equal(fixed[0:4], nufxRecordMagic) {
			return 0, nil, fmt.Errorf("nufx: record #%d missing NuFX magic at offset %d", recIdx, pos)
		}
		wantRecCRC := binary.LittleEndian.Uint16(fixed[4:6])
		attribCount := int64(binary.LittleEndian.Uint16(fixed[6:8]))
		if attribCount < 58 || pos+attribCount > masterEOF {
			return 0, nil, fmt.Errorf("nufx: record #%d invalid attribCount %d", recIdx, attribCount)
		}
		recVer := binary.LittleEndian.Uint16(fixed[8:10])
		numThreads := binary.LittleEndian.Uint32(fixed[10:14])
		if numThreads > maxThreadsPerRecord {
			return 0, nil, fmt.Errorf("nufx: record #%d thread count %d exceeds %d", recIdx, numThreads, maxThreadsPerRecord)
		}
		filesysID := binary.LittleEndian.Uint16(fixed[14:16])
		filesysInfo := binary.LittleEndian.Uint16(fixed[16:18])
		sep := byte(filesysInfo & 0xFF)
		extraType := binary.LittleEndian.Uint32(fixed[26:30])
		storageType := binary.LittleEndian.Uint16(fixed[30:32])
		modTime := parseNuFXTime(fixed[40:48])

		// Old-style filename length is the last 2 bytes of attribCount.
		var fnLenBuf [2]byte
		if _, err := r.ReadAt(fnLenBuf[:], pos+attribCount-2); err != nil {
			return 0, nil, err
		}
		oldFnLen := int64(binary.LittleEndian.Uint16(fnLenBuf[:]))
		hdrLen := attribCount + oldFnLen + int64(numThreads)*16
		if hdrLen > 65536 || pos+hdrLen > masterEOF {
			return 0, nil, fmt.Errorf("nufx: record #%d header exceeds bounds", recIdx)
		}

		hdrBuf := make([]byte, int(hdrLen))
		if _, err := r.ReadAt(hdrBuf, pos); err != nil {
			return 0, nil, err
		}
		if gotCRC := crc16.ChecksumXMODEM(hdrBuf[6:]); gotCRC != wantRecCRC {
			return 0, nil, fmt.Errorf("nufx: record #%d header CRC-16 mismatch (expected %04X, got %04X)", recIdx, wantRecCRC, gotCRC)
		}

		var oldName string
		if oldFnLen > 0 {
			oldName = cleanNuFXFilename(hdrBuf[attribCount:attribCount+oldFnLen], filesysID, sep)
		}

		curDataPos := pos + hdrLen
		threadOff := attribCount + oldFnLen

		var nameThread *nufxThread
		var dataThread, rsrcThread, diskThread *nufxThread
		threads := make([]nufxThread, int(numThreads))

		for tIdx := 0; tIdx < int(numThreads); tIdx++ {
			th := hdrBuf[threadOff : threadOff+16]
			threadOff += 16

			t := nufxThread{
				class:      binary.LittleEndian.Uint16(th[0:2]),
				method:     binary.LittleEndian.Uint16(th[2:4]),
				kind:       binary.LittleEndian.Uint16(th[4:6]),
				crc16:      binary.LittleEndian.Uint16(th[6:8]),
				origLen:    int64(binary.LittleEndian.Uint32(th[8:12])),
				compLen:    int64(binary.LittleEndian.Uint32(th[12:16])),
				dataOffset: curDataPos,
			}
			if t.class == 2 && t.kind == 1 {
				blockSize := int64(storageType)
				if blockSize < 128 {
					blockSize = 512
				}
				t.origLen = int64(extraType) * blockSize
			}
			if (recVer >= 2 && t.class == 2 && t.method != 0) || (recVer >= 3 && t.class == 2) {
				t.checkCRC = true
			}
			curDataPos += t.compLen
			if curDataPos > masterEOF {
				return 0, nil, fmt.Errorf("nufx: record #%d thread #%d out of bounds", recIdx, tIdx)
			}
			threads[tIdx] = t
			if t.class == 3 && t.kind == 0 {
				nameThread = &threads[tIdx]
			} else if t.class == 2 && t.kind == 0 {
				dataThread = &threads[tIdx]
			} else if t.class == 2 && t.kind == 2 {
				rsrcThread = &threads[tIdx]
			} else if t.class == 2 && t.kind == 1 {
				diskThread = &threads[tIdx]
			}
		}

		// Determine filename (prefer filename thread over old-style header filename).
		// Some ShrinkIt v1/v2 archives leave threadEOF == 0 and store the name in compLen.
		name := oldName
		if nameThread != nil && nameThread.method == 0 {
			fnLen := nameThread.origLen
			if fnLen == 0 {
				fnLen = nameThread.compLen
			}
			if fnLen > 0 && fnLen <= 1024 && fnLen <= nameThread.compLen {
				nb, err := archiveutil.ReadSlice(r, size, nameThread.dataOffset, fnLen)
				if err == nil {
					if s := cleanNuFXFilename(nb, filesysID, sep); s != "" {
						name = s
					}
				}
			}
		}
		if name == "" {
			name = fmt.Sprintf("record_%03d", recIdx)
		}

		if diskThread != nil {
			if _, err := archiveutil.CheckOutputSize(diskThread.origLen, 0); err != nil {
				return 0, nil, fmt.Errorf("nufx: %w", err)
			}
			diskName := name
			if !strings.Contains(diskName, ".") {
				diskName += ".po"
			}
			entries = append(entries, nufxEntry{
				name:    diskName,
				modTime: modTime,
				thread:  *diskThread,
				kindTag: "disk",
			})
		}
		if dataThread != nil {
			if _, err := archiveutil.CheckOutputSize(dataThread.origLen, 0); err != nil {
				return 0, nil, fmt.Errorf("nufx: %w", err)
			}
			entries = append(entries, nufxEntry{
				name:    name,
				modTime: modTime,
				thread:  *dataThread,
			})
		}
		if rsrcThread != nil {
			if _, err := archiveutil.CheckOutputSize(rsrcThread.origLen, 0); err != nil {
				return 0, nil, fmt.Errorf("nufx: %w", err)
			}
			entries = append(entries, nufxEntry{
				name:    name + ".rsrc",
				modTime: modTime,
				thread:  *rsrcThread,
				kindTag: "rsrc",
			})
		}

		pos = curDataPos
	}

	return masterVer, entries, nil
}

func decodeThread(r io.ReaderAt, size int64, t nufxThread) ([]byte, error) {
	if t.origLen == 0 {
		return []byte{}, nil
	}
	if _, err := archiveutil.CheckOutputSize(t.origLen, 0); err != nil {
		return nil, fmt.Errorf("nufx: %w", err)
	}
	raw, err := archiveutil.ReadSlice(r, size, t.dataOffset, t.compLen)
	if err != nil {
		return nil, err
	}

	var out []byte
	switch t.method {
	case 0: // Store
		if int64(len(raw)) < t.origLen {
			return nil, fmt.Errorf("nufx: stored thread truncated (%d < %d)", len(raw), t.origLen)
		}
		out = raw[:t.origLen]
	case 1: // Squeeze (Huffman + RLE90)
		// NuFX Squeeze threads may be raw Squeeze (nodeCount + tree) or USQ-prefixed (0x76 0xFF).
		src := raw
		if len(src) >= 4 && src[0] == 0x76 && src[1] == 0xFF {
			// Skip 2-byte magic + 2-byte checksum + null-terminated filename.
			nul := bytes.IndexByte(src[4:], 0)
			if nul >= 0 {
				src = src[4+nul+1:]
			}
		}
		out, err = gsarc.DecodeARCMethod(4, bytes.NewReader(src), t.origLen)
	case 2: // ShrinkIt LZW/1
		out, err = decodeLZW1(raw, t.origLen)
	case 3: // ShrinkIt LZW/2
		out, err = decodeLZW2(raw, t.origLen)
	case 4: // 12-bit Unix compress
		var buf bytes.Buffer
		err = lzwstd.Decode(bytes.NewReader(raw), &buf, lzwstd.UnixCompressConfig(12, t.origLen))
		out = buf.Bytes()
	case 5: // 16-bit Unix compress
		var buf bytes.Buffer
		err = lzwstd.Decode(bytes.NewReader(raw), &buf, lzwstd.UnixCompressConfig(16, t.origLen))
		out = buf.Bytes()
	default:
		return nil, fmt.Errorf("nufx: unsupported compression method %d", t.method)
	}
	if err != nil {
		return nil, err
	}
	if int64(len(out)) != t.origLen {
		return nil, fmt.Errorf("nufx: length mismatch (expected %d, got %d)", t.origLen, len(out))
	}
	if t.checkCRC {
		// NuFX v2/v3 data/rsrc threads use CRC-16/IBM3740 (CCITT-FALSE: poly 0x1021, init 0xFFFF).
		if got := crc16.ChecksumIBM3740(out); got != t.crc16 {
			return nil, fmt.Errorf("nufx: thread CRC-16 mismatch (expected %04X, got %04X)", t.crc16, got)
		}
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	ver, _, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("NuFX v%d", ver),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, ents, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		m := methodName(e.thread.method)
		if e.kindTag != "" {
			m += " (" + e.kindTag + ")"
		}
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.thread.origLen,
			CompressedSize: e.thread.compLen,
			ModTime:        e.modTime,
			Method:         m,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, ents, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		data, err := decodeThread(r, size, e.thread)
		if err != nil {
			return fmt.Errorf("nufx: entry %q: %w", e.name, err)
		}
		m := methodName(e.thread.method)
		if e.kindTag != "" {
			m += " (" + e.kindTag + ")"
		}
		entry := format.Entry{
			Name:           e.name,
			Size:           e.thread.origLen,
			CompressedSize: e.thread.compLen,
			ModTime:        e.modTime,
			Method:         m,
			CRC:            uint32(e.thread.crc16),
			HasCRC:         e.thread.checkCRC,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

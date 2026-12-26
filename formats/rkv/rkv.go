// Package rkv implements extraction for Malcolm Taylor's RKIVE (.rkv) archives
// (v1.92beta1 format).
package rkv

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	rkvTrailerSize = 20
	rkvHashSize    = 16
	rkvFooterSize  = rkvTrailerSize + rkvHashSize // 36 bytes
	rkvVer192b1    = 0x1192                       // version 1.92 beta 1
	rkvChunkSize   = 0x1770                       // 6000 bytes (matches rkive.exe)
)

// MSB-first CRC-32 table with polynomial 0x04C11DB7 (matches RKIVE 0x2CA98).
var rkvCRC32Table [256]uint32

func init() {
	for i := 0; i < 256; i++ {
		c := uint32(i) << 24
		for j := 0; j < 8; j++ {
			if c&0x80000000 != 0 {
				c = (c << 1) ^ 0x04C11DB7
			} else {
				c <<= 1
			}
		}
		rkvCRC32Table[i] = c
	}
}

func rkvCRC32Update(crc uint32, data []byte) uint32 {
	for _, b := range data {
		crc = (crc << 8) ^ rkvCRC32Table[byte(crc>>24)^b]
	}
	return crc
}

type rkvTrailer struct {
	dataStart uint32
	dirOff    uint32
	dirVol    uint16
	numFiles  uint32
	numVols   uint16
	verWord   uint16
}

type rkvEntry struct {
	name     string
	origSize uint32
	compSize uint32
	flags    uint16
	crc32    uint32
	timeLo   uint16
	timeHi   uint16
}

type rkvFormat struct{}

func init() {
	format.Register(&rkvFormat{})
}

func (f *rkvFormat) ID() string          { return "rkv" }
func (f *rkvFormat) Name() string        { return "RKIVE" }
func (f *rkvFormat) Extensions() []string { return []string{"rkv"} }
func (f *rkvFormat) Headerless() bool    { return false }

func computeDefaultHash(trailerRaw []byte) [16]byte {
	var in [36]byte
	// Default (unencrypted, unlocked) key at 0x2BD14 is 16 zero bytes.
	copy(in[16:], trailerRaw)
	sum := sha1.Sum(in[:])
	// RKIVE's SHA1Final writes the 5 uint32 words in little-endian order,
	// then compares bytes [1..17] against the 16-byte hash stored at EOF-36.
	var le [20]byte
	for i := 0; i < 5; i++ {
		le[i*4+0] = sum[i*4+3]
		le[i*4+1] = sum[i*4+2]
		le[i*4+2] = sum[i*4+1]
		le[i*4+3] = sum[i*4+0]
	}
	var out [16]byte
	copy(out[:], le[1:17])
	return out
}

func parseTrailer(r io.ReaderAt, size int64) (rkvTrailer, [16]byte, [20]byte, error) {
	var tr rkvTrailer
	var storedHash [16]byte
	var trRaw [20]byte
	if size < rkvFooterSize+3 {
		return tr, storedHash, trRaw, fmt.Errorf("rkv: file too small")
	}
	var footer [rkvFooterSize]byte
	if _, err := r.ReadAt(footer[:], size-rkvFooterSize); err != nil {
		return tr, storedHash, trRaw, fmt.Errorf("rkv: reading footer: %w", err)
	}
	copy(storedHash[:], footer[:rkvHashSize])
	copy(trRaw[:], footer[rkvHashSize:])
	if trRaw[18] != 'R' || trRaw[19] != 'K' {
		return tr, storedHash, trRaw, fmt.Errorf("rkv: missing RK trailer signature")
	}
	tr = rkvTrailer{
		dataStart: binary.LittleEndian.Uint32(trRaw[0:4]),
		dirOff:    binary.LittleEndian.Uint32(trRaw[4:8]),
		dirVol:    binary.LittleEndian.Uint16(trRaw[8:10]),
		numFiles:  binary.LittleEndian.Uint32(trRaw[10:14]),
		numVols:   binary.LittleEndian.Uint16(trRaw[14:16]),
		verWord:   binary.LittleEndian.Uint16(trRaw[16:18]),
	}
	return tr, storedHash, trRaw, nil
}

func (f *rkvFormat) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	tr, storedHash, trRaw, err := parseTrailer(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	if tr.verWord != rkvVer192b1 {
		return format.ProbeResult{}
	}
	if int64(tr.dataStart) >= size-rkvFooterSize || int64(tr.dirOff) >= size-rkvFooterSize {
		return format.ProbeResult{}
	}
	if tr.numFiles == 0 || tr.numFiles > 1_000_000 {
		return format.ProbeResult{}
	}
	wantHash := computeDefaultHash(trRaw[:])
	if bytes.Equal(storedHash[:], wantHash[:]) {
		return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "RKIVE v1.92b1"}
	}
	// Password-locked or encrypted RKIVE archive: still check stream header mode byte
	// at dirOff to avoid false positives on random trailing "RK" bytes.
	var hdr [3]byte
	if _, err := r.ReadAt(hdr[:], int64(tr.dirOff)); err != nil {
		return format.ProbeResult{}
	}
	if tr.dataStart == 0 && tr.dirVol == 0 && tr.numVols == 0 && tr.dirOff >= 3 && (hdr[0]&0x0F) <= 10 {
		return format.ProbeResult{Confidence: format.ConfidenceHeuristic, Variant: "RKIVE v1.92b1 (locked/encrypted)"}
	}
	return format.ProbeResult{}
}

func readArchiveDir(r io.ReaderAt, size int64) (rkvTrailer, string, []rkvEntry, error) {
	tr, storedHash, trRaw, err := parseTrailer(r, size)
	if err != nil {
		return tr, "", nil, err
	}
	if tr.verWord != rkvVer192b1 {
		return tr, "", nil, fmt.Errorf("rkv: unsupported archive version 0x%04x", tr.verWord)
	}
	if tr.numVols != 0 || tr.dirVol != 0 {
		return tr, "", nil, fmt.Errorf("rkv: multi-volume archives are not supported")
	}
	wantHash := computeDefaultHash(trRaw[:])
	if !bytes.Equal(storedHash[:], wantHash[:]) {
		return tr, "", nil, fmt.Errorf("rkv: encrypted or password-locked archive is not supported")
	}
	payloadEnd := size - rkvFooterSize
	if int64(tr.dataStart) > payloadEnd || int64(tr.dirOff) >= payloadEnd {
		return tr, "", nil, fmt.Errorf("rkv: invalid directory offset %d (size=%d)", tr.dirOff, size)
	}
	if tr.numFiles > 1_000_000 {
		return tr, "", nil, fmt.Errorf("rkv: unreasonable file count %d", tr.numFiles)
	}

	dirBytes, err := archiveutil.ReadSlice(r, size, int64(tr.dirOff), payloadEnd-int64(tr.dirOff))
	if err != nil {
		return tr, "", nil, fmt.Errorf("rkv: reading directory stream: %w", err)
	}

	dec, err := newRKVStreamDecoder(dirBytes)
	if err != nil {
		return tr, "", nil, fmt.Errorf("rkv: directory stream init: %w", err)
	}

	n := int(tr.numFiles)
	entries := make([]rkvEntry, n)

	// Column 1: filenames (0x105E8..0x106E3).
	var b1 [1]byte
	var b2 [2]byte
	var b4 [4]byte
	for i := 0; i < n; i++ {
		if err := dec.read(b1[:]); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: directory name length: %w", err)
		}
		var nameLen int
		if b1[0] == 0xFF {
			if err := dec.read(b2[:]); err != nil {
				return tr, "", nil, fmt.Errorf("rkv: directory long name length: %w", err)
			}
			nameLen = int(binary.LittleEndian.Uint16(b2[:])) + 0x100
		} else {
			nameLen = int(b1[0]) + 1
		}
		nb := make([]byte, nameLen)
		if err := dec.read(nb); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: directory name: %w", err)
		}
		entries[i].name = strings.ReplaceAll(string(nb), "\\", "/")
	}

	// Column 2: 16-bit flags/attributes byte-sliced MSB then LSB (0x106E9..0x1077C).
	for i := 0; i < n; i++ {
		if err := dec.read(b1[:]); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: directory flags hi: %w", err)
		}
		entries[i].flags = uint16(b1[0]) << 8
	}
	for i := 0; i < n; i++ {
		if err := dec.read(b1[:]); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: directory flags lo: %w", err)
		}
		entries[i].flags |= uint16(b1[0])
	}

	// Column 3: origSize (+0x04) and compSize (+0x08), 4 MSB-to-LSB passes (0x1077E..0x108D8).
	for shift := uint(24); ; shift -= 8 {
		for i := 0; i < n; i++ {
			if err := dec.read(b2[:]); err != nil {
				return tr, "", nil, fmt.Errorf("rkv: directory sizes: %w", err)
			}
			entries[i].origSize |= uint32(b2[0]) << shift
			entries[i].compSize |= uint32(b2[1]) << shift
		}
		if shift == 0 {
			break
		}
	}

	// Column 4: two uint16 timestamp fields (+0x14, +0x16) (0x108DA..0x10956).
	for i := 0; i < n; i++ {
		if err := dec.read(b4[:]); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: directory timestamp: %w", err)
		}
		entries[i].timeLo = binary.LittleEndian.Uint16(b4[0:2])
		entries[i].timeHi = binary.LittleEndian.Uint16(b4[2:4])
	}

	// Column 5: CRC-32 (+0x10) (0x10958..0x109CB).
	for i := 0; i < n; i++ {
		if err := dec.read(b4[:]); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: directory crc32: %w", err)
		}
		entries[i].crc32 = binary.LittleEndian.Uint32(b4[:])
	}

	method := "RKIVE"
	if int64(tr.dataStart) < payloadEnd {
		var modeByte [1]byte
		if _, err := r.ReadAt(modeByte[:], int64(tr.dataStart)); err != nil {
			return tr, "", nil, fmt.Errorf("rkv: reading data stream header: %w", err)
		}
		method = modeName(int(modeByte[0] & 0x0F))
	}
	return tr, method, entries, nil
}

func modeName(mode int) string {
	switch mode {
	case 0:
		return "Fast-1"
	case 1:
		return "Fast-2"
	case 2:
		return "Fast-3"
	case 4:
		return "Binary-1"
	case 5:
		return "Binary-2"
	case 6:
		return "Binary-3"
	case 8:
		return "Text-1"
	case 9:
		return "Text-2"
	case 10:
		return "Text-3"
	default:
		return fmt.Sprintf("Mode-%d", mode)
	}
}

func rkvEntryTime(e rkvEntry) time.Time {
	return archtime.FromDOSParts(e.timeHi, e.timeLo)
}

func (f *rkvFormat) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	_, method, entries, err := readArchiveDir(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(entries))
	for _, e := range entries {
		isDir := e.flags&0x10 != 0
		out = append(out, format.Entry{
			Name:           e.name,
			Size:           int64(e.origSize),
			CompressedSize: int64(e.compSize),
			ModTime:        rkvEntryTime(e),
			IsDir:          isDir,
			Method:         method,
			CRC:            e.crc32,
			HasCRC:         !isDir,
		})
	}
	return out, nil
}

func (f *rkvFormat) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	tr, method, entries, err := readArchiveDir(r, size)
	if err != nil {
		return err
	}
	payloadEnd := size - rkvFooterSize
	dataBytes, err := archiveutil.ReadSlice(r, size, int64(tr.dataStart), payloadEnd-int64(tr.dataStart))
	if err != nil {
		return fmt.Errorf("rkv: reading data stream: %w", err)
	}

	dec, err := newRKVStreamDecoder(dataBytes)
	if err != nil {
		return err
	}

	chunkBuf := make([]byte, rkvChunkSize)
	for _, e := range entries {
		isDir := e.flags&0x10 != 0
		fe := format.Entry{
			Name:           e.name,
			Size:           int64(e.origSize),
			CompressedSize: int64(e.compSize),
			ModTime:        rkvEntryTime(e),
			IsDir:          isDir,
			Method:         method,
			CRC:            e.crc32,
			HasCRC:         !isDir,
		}
		if isDir {
			if err := sink.WriteEntry(fe, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		if e.flags&0x40 != 0 {
			dec.resetLitModel()
		}
		dec.setTextHint(e.flags&0x0100 != 0)

		if e.flags&0x0600 != 0 {
			return fmt.Errorf("rkv: multimedia image filter (flags=0x%04x) for %q is not supported", e.flags, e.name)
		}

		initCap, err := archiveutil.CheckOutputSize(int64(e.origSize), 0)
		if err != nil {
			return fmt.Errorf("rkv: %q: %w", e.name, err)
		}
		rem := int64(e.origSize)
		useDelta := e.flags&0x80 != 0
		var out bytes.Buffer
		if initCap > 0 {
			out.Grow(initCap)
		}
		crc := uint32(0xFFFFFFFF)

		for rem > 0 {
			n := int(rkvChunkSize)
			if rem < int64(n) {
				n = int(rem)
			}
			buf := chunkBuf[:n]
			if useDelta {
				err = dec.readDelta(buf)
			} else {
				err = dec.read(buf)
			}
			if err != nil {
				return fmt.Errorf("rkv: decompressing %q: %w", e.name, err)
			}
			crc = rkvCRC32Update(crc, buf)
			out.Write(buf)
			rem -= int64(n)
		}
		if ^crc != e.crc32 {
			return fmt.Errorf("rkv: CRC-32 mismatch for %q: got 0x%08x, want 0x%08x", e.name, ^crc, e.crc32)
		}
		if err := sink.WriteEntry(fe, bytes.NewReader(out.Bytes())); err != nil {
			return err
		}
	}
	return nil
}

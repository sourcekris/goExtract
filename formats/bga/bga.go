package bga

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements BGA Archive (.bza / .gza, QBga32 by k.inaba) extraction.
//
// Each member starts with a 28-byte fixed header + path + filename, followed by
// a standard gzip ("GZIP") or bzip2 ("BZ2\x00") compressed stream.
type Format struct{}

func (f *Format) ID() string           { return "bga" }
func (f *Format) Name() string         { return "BGA Archive (.bza/.gza)" }
func (f *Format) Extensions() []string { return []string{"bza", "gza"} }
func (f *Format) Headerless() bool     { return false }

const (
	fixedHeaderSize = 28
	methodGZIP      = "GZIP"
	methodBZ2       = "BZ2\x00"
)

type bgaMember struct {
	entry      format.Entry
	method     string
	dataOffset int64
	compSize   int64
}

func headerChecksumOK(want uint32, hdr []byte) bool {
	var uSum uint32
	var sSum int32
	for _, b := range hdr {
		uSum += uint32(b)
		sSum += int32(int8(b))
	}
	return want == uSum || want == uint32(sSum)
}

func parseMembers(r io.ReaderAt, size int64) ([]bgaMember, string, error) {
	if size < fixedHeaderSize {
		return nil, "", fmt.Errorf("bga: archive too small (%d bytes)", size)
	}
	var members []bgaMember
	var firstMethod string
	off := int64(0)

	for off < size {
		if size-off < fixedHeaderSize {
			return nil, "", fmt.Errorf("bga: truncated member header at %d", off)
		}
		var fix [fixedHeaderSize]byte
		if _, err := r.ReadAt(fix[:], off); err != nil {
			return nil, "", fmt.Errorf("bga: read header at %d: %w", off, err)
		}
		wantSum := binary.LittleEndian.Uint32(fix[0:4])
		method := string(fix[4:8])
		if method != methodGZIP && method != methodBZ2 {
			return nil, "", fmt.Errorf("bga: unsupported method %q at %d", method, off)
		}
		compSize := int64(binary.LittleEndian.Uint32(fix[8:12]))
		origSize := int64(binary.LittleEndian.Uint32(fix[12:16]))
		dosDate := binary.LittleEndian.Uint16(fix[16:18])
		dosTime := binary.LittleEndian.Uint16(fix[18:20])
		attrib := fix[20]
		headerType := fix[21]
		if headerType > 2 {
			return nil, "", fmt.Errorf("bga: unsupported header type %d", headerType)
		}
		dirLen := int64(binary.LittleEndian.Uint16(fix[24:26]))
		fileLen := int64(binary.LittleEndian.Uint16(fix[26:28]))
		nameLen := dirLen + fileLen
		if nameLen == 0 || nameLen > 4096 {
			return nil, "", fmt.Errorf("bga: invalid filename length %d", nameLen)
		}
		hdrTotal := int64(fixedHeaderSize) + nameLen
		if off+hdrTotal > size {
			return nil, "", fmt.Errorf("bga: truncated filename at %d", off)
		}
		rawName := make([]byte, int(nameLen))
		if _, err := r.ReadAt(rawName, off+fixedHeaderSize); err != nil {
			return nil, "", fmt.Errorf("bga: read filename: %w", err)
		}

		// Verify checksum over bytes [4..fixedHeaderSize+nameLen).
		chkBuf := make([]byte, fixedHeaderSize-4+int(nameLen))
		copy(chkBuf, fix[4:])
		copy(chkBuf[fixedHeaderSize-4:], rawName)
		if !headerChecksumOK(wantSum, chkBuf) {
			return nil, "", fmt.Errorf("bga: header checksum mismatch at %d", off)
		}

		dataOff := off + hdrTotal
		if dataOff+compSize > size {
			return nil, "", fmt.Errorf("bga: member data exceeds archive size at %d", off)
		}

		// Combine dirName + fileName cleanly.
		var fullRaw []byte
		if dirLen > 0 {
			dirPart := rawName[:dirLen]
			filePart := rawName[dirLen:]
			fullRaw = append(fullRaw, dirPart...)
			if len(dirPart) > 0 && dirPart[len(dirPart)-1] != '\\' && dirPart[len(dirPart)-1] != '/' && len(filePart) > 0 {
				fullRaw = append(fullRaw, '/')
			}
			fullRaw = append(fullRaw, filePart...)
		} else {
			fullRaw = rawName
		}
		name, err := archiveutil.CleanName(fullRaw)
		if err != nil {
			return nil, "", fmt.Errorf("bga: member name: %w", err)
		}

		isDir := (attrib & 0x10) != 0
		dispMethod := "GZIP"
		if method == methodBZ2 {
			dispMethod = "BZIP2"
		}
		if firstMethod == "" {
			firstMethod = dispMethod
		}

		members = append(members, bgaMember{
			entry: format.Entry{
				Name:           name,
				Size:           origSize,
				CompressedSize: compSize,
				ModTime:        archtime.FromDOSParts(dosDate, dosTime),
				Method:         dispMethod,
				IsDir:          isDir,
			},
			method:     method,
			dataOffset: dataOff,
			compSize:   compSize,
		})
		off = dataOff + compSize
	}

	if len(members) == 0 {
		return nil, "", fmt.Errorf("bga: empty archive")
	}
	return members, firstMethod, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, firstMethod, err := parseMembers(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	variant := "GZA (GZIP)"
	if firstMethod == "BZIP2" {
		variant = "BZA (BZIP2)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseMembers(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseMembers(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.entry.IsDir {
			if err := sink.WriteEntry(m.entry, nil); err != nil {
				return err
			}
			continue
		}
		if m.compSize == 0 && m.entry.Size == 0 {
			if err := sink.WriteEntry(m.entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if _, err := archiveutil.CheckOutputSize(m.entry.Size, archiveutil.DefaultMaxMemberBytes); err != nil {
			return fmt.Errorf("bga: %s: %w", m.entry.Name, err)
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.compSize)
		var decReader io.Reader
		switch m.method {
		case methodGZIP:
			gr, err := gzip.NewReader(sr)
			if err != nil {
				return fmt.Errorf("bga: gzip open %s: %w", m.entry.Name, err)
			}
			decReader = gr
			err = sink.WriteEntry(m.entry, io.LimitReader(decReader, archiveutil.DefaultMaxMemberBytes))
			gr.Close()
			if err != nil {
				return err
			}
		case methodBZ2:
			decReader = bzip2.NewReader(sr)
			if err := sink.WriteEntry(m.entry, io.LimitReader(decReader, archiveutil.DefaultMaxMemberBytes)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("bga: unsupported method %q", m.method)
		}
	}
	return nil
}

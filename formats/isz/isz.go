package isz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	iszSignature  uint32 = 0x8C655D13 // 13 5D 65 8C
	iszMinHdrSize        = 55
	iszMaxDirs           = 10000
	iszMaxFiles          = 50000
	iszMaxDirName        = 32768
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for InstallShield v3 Z archives (.z / .lib,
// created by Stirling Technologies' icomp/i3comp), supporting Store and PKWARE DCL Implode.
type Format struct{}

func (f *Format) ID() string           { return "isz" }
func (f *Format) Name() string         { return "InstallShield Z Archive" }
func (f *Format) Extensions() []string { return []string{"z", "lib"} }
func (f *Format) Headerless() bool     { return false }

type iszMember struct {
	name       string
	origSize   int64
	compSize   int64
	dataOffset int64
	modTime    time.Time
	attribs    byte
	isSplit    bool
	startVol   byte
}

type parsedISZ struct {
	volumeNumber byte
	isMultiVol   bool
	members      []iszMember
}

func (m iszMember) isStored() bool {
	return (m.attribs & 0x10) != 0
}

func (m iszMember) methodName() string {
	if m.isStored() {
		return "Store"
	}
	return "DCL Implode"
}

func parseISZ(r io.ReaderAt, size int64) (*parsedISZ, error) {
	if size < iszMinHdrSize {
		return nil, fmt.Errorf("isz: archive too small (%d bytes)", size)
	}
	var hdr [iszMinHdrSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != iszSignature {
		return nil, errors.New("isz: invalid signature")
	}

	multivolFlag := binary.LittleEndian.Uint16(hdr[10:12])
	numFiles := int(binary.LittleEndian.Uint16(hdr[12:14]))
	if numFiles > iszMaxFiles {
		return nil, fmt.Errorf("isz: implausible file count %d", numFiles)
	}

	var volumeNumber byte
	isMultiVol := false
	if multivolFlag != 0 {
		volCount := hdr[30]
		volumeNumber = hdr[31]
		if volCount != 1 || volumeNumber > 1 {
			isMultiVol = true
		}
	}

	dirPos := int64(binary.LittleEndian.Uint32(hdr[41:45]))
	numDirs := int(binary.LittleEndian.Uint16(hdr[49:51]))
	fileListPos := int64(binary.LittleEndian.Uint32(hdr[51:55]))

	if numDirs > iszMaxDirs {
		return nil, fmt.Errorf("isz: implausible directory count %d", numDirs)
	}
	if numDirs > 0 && (dirPos < iszMinHdrSize || dirPos >= size) {
		return nil, fmt.Errorf("isz: directory table offset %d out of bounds", dirPos)
	}
	if numFiles > 0 && (fileListPos < iszMinHdrSize || fileListPos >= size) {
		return nil, fmt.Errorf("isz: file table offset %d out of bounds", fileListPos)
	}

	dirs := make([]string, numDirs)
	pos := dirPos
	for i := 0; i < numDirs; i++ {
		if pos+6 > size {
			return nil, fmt.Errorf("isz: truncated directory entry %d at offset %d", i, pos)
		}
		var dh [6]byte
		if _, err := r.ReadAt(dh[:], pos); err != nil {
			return nil, err
		}
		segSize := int64(binary.LittleEndian.Uint16(dh[2:4]))
		nameLen := int64(binary.LittleEndian.Uint16(dh[4:6]))
		if segSize < 6 || pos+segSize > size || 6+nameLen > segSize || nameLen > iszMaxDirName {
			return nil, fmt.Errorf("isz: invalid directory entry %d geometry (seg=%d, nameLen=%d)", i, segSize, nameLen)
		}
		if nameLen > 0 {
			nb := make([]byte, nameLen)
			if _, err := r.ReadAt(nb, pos+6); err != nil {
				return nil, err
			}
			if nul := bytes.IndexByte(nb, 0); nul >= 0 {
				nb = nb[:nul]
			}
			dirs[i] = strings.Trim(strings.ReplaceAll(string(nb), "\\", "/"), "/")
		}
		pos += segSize
	}

	members := make([]iszMember, 0, numFiles)
	pos = fileListPos
	for i := 0; i < numFiles; i++ {
		if pos+30 > size {
			return nil, fmt.Errorf("isz: truncated file entry %d at offset %d", i, pos)
		}
		var fh [30]byte
		if _, err := r.ReadAt(fh[:], pos); err != nil {
			return nil, err
		}
		dirID := int(binary.LittleEndian.Uint16(fh[1:3]))
		if numDirs > 0 && dirID >= numDirs {
			return nil, fmt.Errorf("isz: file entry %d invalid dir ID %d (numDirs=%d)", i, dirID, numDirs)
		}
		origSize := int64(binary.LittleEndian.Uint32(fh[3:7]))
		compSize := int64(binary.LittleEndian.Uint32(fh[7:11]))
		dataOff := int64(binary.LittleEndian.Uint32(fh[11:15]))
		dosDate := binary.LittleEndian.Uint16(fh[15:17])
		dosTime := binary.LittleEndian.Uint16(fh[17:19])
		segSize := int64(binary.LittleEndian.Uint16(fh[23:25]))
		attribs := fh[25]
		isSplit := fh[26] != 0
		startVol := fh[28]
		nameLen := int64(fh[29])

		if segSize < 30 || pos+segSize > size || 30+nameLen > segSize {
			return nil, fmt.Errorf("isz: invalid file entry %d geometry (seg=%d, nameLen=%d)", i, segSize, nameLen)
		}
		nb := make([]byte, nameLen)
		if nameLen > 0 {
			if _, err := r.ReadAt(nb, pos+30); err != nil {
				return nil, err
			}
			if nul := bytes.IndexByte(nb, 0); nul >= 0 {
				nb = nb[:nul]
			}
		}
		baseName := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(nb)), "\\", "/"), "/")
		if baseName == "" {
			baseName = fmt.Sprintf("file_%03d", i)
		}
		fullName := baseName
		if dirID < len(dirs) && dirs[dirID] != "" {
			fullName = dirs[dirID] + "/" + baseName
		}

		if !isSplit && startVol == volumeNumber {
			if dataOff < 0 || compSize < 0 || dataOff+compSize > size {
				return nil, fmt.Errorf("isz: member %q payload [%d..%d] out of bounds", fullName, dataOff, dataOff+compSize)
			}
		}

		members = append(members, iszMember{
			name:       fullName,
			origSize:   origSize,
			compSize:   compSize,
			dataOffset: dataOff,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
			attribs:    attribs,
			isSplit:    isSplit,
			startVol:   startVol,
		})
		pos += segSize
	}

	return &parsedISZ{
		volumeNumber: volumeNumber,
		isMultiVol:   isMultiVol,
		members:      members,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < iszMinHdrSize {
		return format.ProbeResult{}
	}
	var sig [4]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint32(sig[:]) != iszSignature {
		return format.ProbeResult{}
	}
	arc, err := parseISZ(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "InstallShield v3"
	if arc.isMultiVol {
		variant = "InstallShield v3 (multi-volume)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseISZ(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.members))
	for i, m := range arc.members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.methodName(),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseISZ(r, size)
	if err != nil {
		return err
	}
	for _, m := range arc.members {
		if m.isSplit {
			return fmt.Errorf("isz: split multi-volume member %q is not supported", m.name)
		}
		if m.startVol != arc.volumeNumber {
			return fmt.Errorf("isz: member %q is on volume %d (archive is volume %d)", m.name, m.startVol, arc.volumeNumber)
		}
		if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
			return fmt.Errorf("isz: %q: %w", m.name, err)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.methodName(),
		}

		if m.origSize == 0 && m.compSize == 0 {
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		if m.isStored() {
			if m.compSize != m.origSize {
				return fmt.Errorf("isz: stored member %q size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			if err := sink.WriteEntry(entry, io.NewSectionReader(r, m.dataOffset, m.compSize)); err != nil {
				return err
			}
			continue
		}

		if err := dcl.ExtractEntry(r, m.dataOffset, m.compSize, entry, sink); err != nil {
			return fmt.Errorf("isz: extract %q: %w", m.name, err)
		}
	}
	return nil
}

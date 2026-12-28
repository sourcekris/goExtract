package lhark

import (
	"bytes"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements LHARK, LHice, and standard LHA/LZH archive extraction
// (-lh0-..-lh7-, -lhx-, -lhd-, and LHARK's custom 64 KiB -lh7-).
type Format struct{}

func (f *Format) ID() string           { return "lhark" }
func (f *Format) Name() string         { return "LHARK / LHA / LHice (-lh0-..-lh7-, -lhx-)" }
func (f *Format) Extensions() []string { return []string{"lzh", "lha", "ice"} }
func (f *Format) Headerless() bool     { return false }

func isSupportedMethod(m string) bool {
	switch m {
	case "-lh0-", "-lh1-", "-lh2-", "-lh3-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lhx-", "-lhd-":
		return true
	default:
		return false
	}
}

func parseMembers(r io.ReaderAt, size int64) ([]lzhuf.Member, error) {
	members, err := lzhuf.ParseLHAMembers(r, size, isSupportedMethod)
	if err != nil {
		return nil, err
	}
	for _, m := range members {
		if !m.IsDir && !m.HasCRC {
			return nil, fmt.Errorf("lhark: member %q missing CRC-16", m.Name)
		}
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 24 {
		return format.ProbeResult{}
	}
	members, err := parseMembers(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	variant := "LHA"
	for _, m := range members {
		if m.OSID == ' ' || m.Method == "-lh7-" {
			variant = "LHARK"
			break
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseMembers(r, size)
	if err != nil {
		return nil, err
	}
	return lzhuf.MembersToEntries(members), nil
}

func decodeVariant(r io.ReaderAt, m lzhuf.Member, variant lzhuf.LH5Variant) ([]byte, error) {
	initCap, err := archiveutil.CheckOutputSize(m.OrigSize, 0)
	if err != nil {
		return nil, err
	}
	sr := io.NewSectionReader(r, m.DataOffset, m.PackedSize)
	var out bytes.Buffer
	if initCap > 0 {
		out.Grow(initCap)
	}
	if err := lzhuf.DecodeLH5x(sr, &out, m.OrigSize, variant, 0x20, false); err != nil {
		return nil, err
	}
	raw := out.Bytes()
	if int64(len(raw)) != m.OrigSize {
		return nil, fmt.Errorf("size mismatch (got %d, want %d)", len(raw), m.OrigSize)
	}
	if got := crc16.ChecksumARC(raw); got != m.CRC16 {
		return nil, fmt.Errorf("CRC-16 mismatch (expected %04X, got %04X)", m.CRC16, got)
	}
	return raw, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseMembers(r, size)
	if err != nil {
		return err
	}

	for _, m := range members {
		if m.IsDir {
			entry := format.Entry{
				Name:    m.Name,
				ModTime: m.ModTime,
				IsDir:   true,
				Method:  m.Method,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		var raw []byte
		method := m.Method

		switch m.Method {
		case "-lh0-":
			if m.PackedSize != m.OrigSize {
				return fmt.Errorf("lhark: stored size mismatch for %q (%d != %d)", m.Name, m.PackedSize, m.OrigSize)
			}
			raw, err = archiveutil.AllocOutput(m.OrigSize)
			if err != nil {
				return fmt.Errorf("lhark: %q: %w", m.Name, err)
			}
			if m.OrigSize > 0 {
				sr := io.NewSectionReader(r, m.DataOffset, m.PackedSize)
				if _, err := io.ReadFull(sr, raw); err != nil {
					return fmt.Errorf("lhark: read %q: %w", m.Name, err)
				}
			}
			if got := crc16.ChecksumARC(raw); got != m.CRC16 {
				return fmt.Errorf("lhark: CRC-16 mismatch for %q (expected %04X, got %04X)", m.Name, m.CRC16, got)
			}
		case "-lh1-", "-lh2-", "-lh3-":
			initCap, capErr := archiveutil.CheckOutputSize(m.OrigSize, 0)
			if capErr != nil {
				return fmt.Errorf("lhark: %q: %w", m.Name, capErr)
			}
			sr := io.NewSectionReader(r, m.DataOffset, m.PackedSize)
			var out bytes.Buffer
			if initCap > 0 {
				out.Grow(initCap)
			}
			switch m.Method {
			case "-lh1-":
				err = lzhuf.DecodeLH1(sr, &out, m.OrigSize)
			case "-lh2-":
				err = lzhuf.DecodeLH2(sr, &out, m.OrigSize)
			case "-lh3-":
				err = lzhuf.DecodeLH3(sr, &out, m.OrigSize)
			}
			if err == nil {
				raw = out.Bytes()
				if int64(len(raw)) != m.OrigSize {
					err = fmt.Errorf("size mismatch (got %d, want %d)", len(raw), m.OrigSize)
				} else if got := crc16.ChecksumARC(raw); got != m.CRC16 {
					err = fmt.Errorf("CRC-16 mismatch (expected %04X, got %04X)", m.CRC16, got)
				}
			}
		case "-lh4-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLH4)
		case "-lh5-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLH5)
		case "-lh6-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLH6)
		case "-lhx-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLHX)
		case "-lh7-":
			// Autodetect LHARK's custom 64 KiB -lh7- vs standard LHA -lh7- via CRC-16 verification.
			preferLHARK := m.OSID == ' ' || m.HeaderLevel <= 1
			if preferLHARK {
				raw, err = decodeVariant(r, m, lzhuf.VariantLHARK)
				if err == nil {
					method = "LHARK (-lh7-)"
				} else {
					if stdRaw, stdErr := decodeVariant(r, m, lzhuf.VariantLH7); stdErr == nil {
						raw = stdRaw
						err = nil
					}
				}
			} else {
				raw, err = decodeVariant(r, m, lzhuf.VariantLH7)
				if err != nil {
					if lkRaw, lkErr := decodeVariant(r, m, lzhuf.VariantLHARK); lkErr == nil {
						raw = lkRaw
						err = nil
						method = "LHARK (-lh7-)"
					}
				}
			}
		default:
			return fmt.Errorf("lhark: unsupported method %q for %q", m.Method, m.Name)
		}
		if err != nil {
			return fmt.Errorf("lhark: decompress %q (%s): %w", m.Name, m.Method, err)
		}

		entry := format.Entry{
			Name:           m.Name,
			Size:           int64(len(raw)),
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			Method:         method,
			CRC:            uint32(m.CRC16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}

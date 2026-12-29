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

func parseMembersAt(r io.ReaderAt, size, off int64) ([]lzhuf.Member, error) {
	sr := io.NewSectionReader(r, off, size-off)
	members, err := lzhuf.ParseLHAMembers(sr, size-off, isSupportedMethod)
	if err != nil {
		return nil, err
	}
	for i := range members {
		if !members[i].IsDir && !members[i].HasCRC {
			return nil, fmt.Errorf("lhark: member %q missing CRC-16", members[i].Name)
		}
		members[i].DataOffset += off
	}
	return members, nil
}

func parseMembers(r io.ReaderAt, size int64) ([]lzhuf.Member, error) {
	members, err := parseMembersAt(r, size, 0)
	if err == nil {
		return members, nil
	}
	// Some historical LHA installers/packages prepend a short non-executable header
	// (e.g., 25-byte "2705684811\x00..." distribution tags) before the first LHA member.
	// Bound the scan below 128 bytes so MacBinary wrappers (128-byte header) and
	// MZ/ELF SFX stubs are still handled by their dedicated detectors.
	const maxPreamble = 64
	if size <= 26 {
		return nil, err
	}
	scanLen := size
	if scanLen > maxPreamble+7 {
		scanLen = maxPreamble + 7
	}
	buf := make([]byte, int(scanLen))
	if _, rerr := r.ReadAt(buf, 0); rerr != nil {
		return nil, err
	}
	// Only scan a short non-container preamble (such as the 25-byte ASCII+NUL
	// "2705684811\x00..." tag used by historical LHA distribution packages).
	// Skip executable stubs and known archive headers (e.g. "PK" ZIPs that may
	// store an uncompressed LHA member right after the local file header).
	if len(buf) >= 2 && ((buf[0] == 'P' && buf[1] == 'K') ||
		(buf[0] == 'M' && buf[1] == 'Z') ||
		(buf[0] == 'Z' && buf[1] == 'M') ||
		(buf[0] == 0x60 && buf[1] == 0x1a) ||
		(buf[0] == 'H' && buf[1] == 'U')) {
		return nil, err
	}
	if len(buf) >= 4 && ((buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') ||
		(buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x03 && buf[3] == 0xf3)) {
		return nil, err
	}
	for off := 1; off <= maxPreamble && off+7 <= len(buf); off++ {
		if buf[off+2] != '-' || buf[off+3] != 'l' || buf[off+4] != 'h' || buf[off+6] != '-' {
			continue
		}
		// Require the preamble bytes before off to be ASCII text / NUL padding only.
		validPreamble := true
		for i := 0; i < off; i++ {
			if buf[i] != 0 && (buf[i] < 0x20 || buf[i] > 0x7e) {
				validPreamble = false
				break
			}
		}
		if !validPreamble {
			continue
		}
		if m, perr := parseMembersAt(r, size, int64(off)); perr == nil && len(m) > 0 {
			return m, nil
		}
	}
	return nil, err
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

package macbinary

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const headerSize = 128

// Classic Mac HFS epoch is 1904-01-01 00:00:00 UTC.
var macEpoch1904 = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)

func init() {
	format.Register(&Format{})
}

// Format implements MacBinary I/II/III (.bin) extraction.
type Format struct{}

func (f *Format) ID() string           { return "macbinary" }
func (f *Format) Name() string         { return "MacBinary" }
func (f *Format) Extensions() []string { return []string{"bin", "macbin"} }
func (f *Format) Headerless() bool     { return false }

type parsedMacBinary struct {
	version    string
	confidence format.Confidence
	name       string
	dataOffset int64
	dataLen    int64
	modTime    time.Time
}

func pad128(n int64) int64 {
	return (n + 127) &^ 127
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	p, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: p.confidence, Variant: p.version}
}

func parseHeader(r io.ReaderAt, size int64) (*parsedMacBinary, error) {
	if size < headerSize {
		return nil, fmt.Errorf("macbinary: file too small (%d bytes)", size)
	}
	var b [headerSize]byte
	if _, err := r.ReadAt(b[:], 0); err != nil {
		return nil, err
	}
	if b[0] != 0 || b[74] != 0 || b[82] != 0 {
		return nil, fmt.Errorf("macbinary: invalid fixed zero header fields")
	}

	fnLen := int(b[1])
	if fnLen < 1 || fnLen > 63 || b[2] == 0 {
		return nil, fmt.Errorf("macbinary: invalid filename length %d", fnLen)
	}
	fnBytes := b[2 : 2+fnLen]
	if nul := bytes.IndexByte(fnBytes, 0); nul >= 0 {
		fnBytes = fnBytes[:nul]
	}
	if len(fnBytes) == 0 {
		return nil, fmt.Errorf("macbinary: empty filename")
	}
	for i, c := range fnBytes {
		if c < 0x20 && !(c == 0x0d && i == len(fnBytes)-1 && len(fnBytes) > 1) {
			return nil, fmt.Errorf("macbinary: control character 0x%02x in filename", c)
		}
	}

	dfLen := int64(binary.BigEndian.Uint32(b[83:87]))
	rfLen := int64(binary.BigEndian.Uint32(b[87:91]))
	if headerSize+dfLen > size {
		return nil, fmt.Errorf("macbinary: data fork length %d exceeds file size %d", dfLen, size)
	}
	if dfLen > 0x7fffffff || rfLen > 0x7fffffff {
		return nil, fmt.Errorf("macbinary: implausible fork lengths")
	}

	hasMBIN := bytes.Equal(b[102:106], []byte("mBIN"))
	extVer := b[122]
	minVer := b[123]
	isV23 := (extVer == 129 && minVer == 129) || (extVer == 130 && (minVer == 129 || minVer == 130))

	secHdrLen := int64(0)
	if isV23 || hasMBIN {
		secHdrLen = int64(binary.BigEndian.Uint16(b[120:122]))
		if headerSize+pad128(secHdrLen)+dfLen > size {
			return nil, fmt.Errorf("macbinary: secondary header + data fork exceed file size")
		}
	}

	crcReported := binary.BigEndian.Uint16(b[124:126])
	crcCalc := crc16.ChecksumXMODEM(b[0:124])
	crcOK := crcReported != 0 && crcReported == crcCalc

	var version string
	var conf format.Confidence

	switch {
	case hasMBIN:
		version = "III"
		conf = format.ConfidenceExact
	case isV23 && crcOK:
		if extVer == 130 {
			version = "III"
		} else {
			version = "II"
		}
		conf = format.ConfidenceExact
	default:
		// Strict MacBinary I fallback: require valid ASCII type/creator, zero unused region,
		// non-zero fork length, and exact padded file length.
		if dfLen == 0 && rfLen == 0 {
			return nil, fmt.Errorf("macbinary: not a valid MacBinary II/III header and empty forks")
		}
		for _, c := range b[65:73] {
			if c < 0x20 || c > 0x7e {
				return nil, fmt.Errorf("macbinary: non-ASCII type/creator in v1 candidate")
			}
		}
		for _, c := range b[99:124] {
			if c != 0 {
				return nil, fmt.Errorf("macbinary: non-zero reserved bytes in v1 candidate")
			}
		}
		minLen := int64(headerSize) + dfLen
		if rfLen > 0 {
			minLen = int64(headerSize) + pad128(dfLen) + rfLen
		}
		if size != minLen && size != pad128(minLen) {
			return nil, fmt.Errorf("macbinary: file length mismatch for v1 candidate")
		}
		version = "I"
		conf = format.ConfidenceHeuristic
	}

	var modTime time.Time
	modRaw := binary.BigEndian.Uint32(b[95:99])
	if modRaw > 0 {
		modTime = macEpoch1904.Add(time.Duration(modRaw) * time.Second)
	}

	return &parsedMacBinary{
		version:    version,
		confidence: conf,
		name:       string(fnBytes),
		dataOffset: headerSize + pad128(secHdrLen),
		dataLen:    dfLen,
		modTime:    modTime,
	}, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	p, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           p.name,
		Size:           p.dataLen,
		CompressedSize: p.dataLen,
		ModTime:        p.modTime,
		Method:         "MacBinary " + p.version,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	p, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	entry := format.Entry{
		Name:           p.name,
		Size:           p.dataLen,
		CompressedSize: p.dataLen,
		ModTime:        p.modTime,
		Method:         "MacBinary " + p.version,
	}
	return sink.WriteEntry(entry, io.NewSectionReader(r, p.dataOffset, p.dataLen))
}

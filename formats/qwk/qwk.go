// Package qwk implements extraction for BBS QWK offline mail message
// containers (MESSAGES.DAT, 128-byte fixed blocks per the Sparkware QWK spec).
package qwk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	blockSize = 128
	qwkPrefix = "Produced by Qmail"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for BBS QWK MESSAGES.DAT files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "qwk" }
func (f *Format) Name() string         { return "BBS QWK Messages" }
func (f *Format) Extensions() []string { return []string{"dat", "qwk"} }
func (f *Format) Headerless() bool     { return false }

type message struct {
	name    string
	content []byte
	rawSize int64
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func slugify(s string) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			sb.WriteRune(r)
		case r == ' ' || r == '.':
			sb.WriteByte('_')
		}
		if sb.Len() >= 32 {
			break
		}
	}
	return strings.Trim(sb.String(), "_")
}

func parseMessages(r io.ReaderAt, size int64) ([]message, error) {
	if size < blockSize || size%blockSize != 0 {
		return nil, fmt.Errorf("qwk: invalid file size %d (must be non-empty multiple of 128)", size)
	}
	var blk0 [blockSize]byte
	if _, err := r.ReadAt(blk0[:], 0); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(blk0[:]), qwkPrefix) {
		return nil, fmt.Errorf("qwk: missing Qmail copyright header")
	}

	var msgs []message
	var hdr [blockSize]byte
	pos := int64(blockSize)
	idx := 0

	for pos+blockSize <= size {
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		if isAllZero(hdr[:]) {
			pos += blockSize
			continue
		}
		blkStr := strings.TrimSpace(string(hdr[116:122]))
		nBlks, err := strconv.Atoi(blkStr)
		if err != nil || nBlks < 1 || pos+int64(nBlks)*blockSize > size {
			return nil, fmt.Errorf("qwk: invalid message block count %q at offset %d", blkStr, pos)
		}

		msgNum := strings.TrimSpace(string(hdr[1:8]))
		date := strings.TrimSpace(string(hdr[8:16]))
		tm := strings.TrimSpace(string(hdr[16:21]))
		to := strings.TrimSpace(string(hdr[21:46]))
		from := strings.TrimSpace(string(hdr[46:71]))
		subj := strings.TrimSpace(string(hdr[71:96]))
		conf := binary.LittleEndian.Uint16(hdr[123:125])

		bodyLen := int64(nBlks-1) * blockSize
		var body []byte
		if bodyLen > 0 {
			rawBody, err := archiveutil.ReadSlice(r, size, pos+blockSize, bodyLen)
			if err != nil {
				return nil, err
			}
			// Trim trailing space/NUL padding on the final 128-byte block and
			// convert QWK line-break byte 0xE3 to '\n'.
			trimmed := bytes.TrimRight(rawBody, " \x00")
			body = bytes.ReplaceAll(trimmed, []byte{0xe3}, []byte{'\n'})
		}

		var out bytes.Buffer
		fmt.Fprintf(&out, "From: %s\nTo: %s\nDate: %s %s\nConference: %d\nMessage-ID: %s\nSubject: %s\n\n",
			from, to, date, tm, conf, msgNum, subj)
		out.Write(body)
		if out.Len() == 0 || out.Bytes()[out.Len()-1] != '\n' {
			out.WriteByte('\n')
		}

		idx++
		slug := slugify(subj)
		var name string
		if slug != "" {
			name = fmt.Sprintf("%04d_%s.txt", idx, slug)
		} else {
			name = fmt.Sprintf("%04d_message.txt", idx)
		}
		if cleaned, err := archiveutil.CleanName([]byte(name)); err == nil && cleaned != "" {
			name = cleaned
		} else {
			name = fmt.Sprintf("%04d_message.txt", idx)
		}

		msgs = append(msgs, message{
			name:    name,
			content: out.Bytes(),
			rawSize: int64(nBlks) * blockSize,
		})
		pos += int64(nBlks) * blockSize
	}

	if len(msgs) == 0 {
		banner := bytes.TrimRight(blk0[:], " \x00")
		banner = append(banner, '\n')
		msgs = append(msgs, message{
			name:    "HEADER.TXT",
			content: banner,
			rawSize: blockSize,
		})
	}
	return msgs, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseMessages(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "QWK",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	msgs, err := parseMessages(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(msgs))
	for i, m := range msgs {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           int64(len(m.content)),
			CompressedSize: m.rawSize,
			Method:         "QWK",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	msgs, err := parseMessages(r, size)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(m.content)),
			CompressedSize: m.rawSize,
			Method:         "QWK",
		}, bytes.NewReader(m.content)); err != nil {
			return err
		}
	}
	return nil
}

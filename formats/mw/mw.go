package mw

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	alphabet  = 256
	maxDict   = 2000000
	maxStack  = 50000
)

func init() {
	format.Register(&Format{})
}

// Format implements Daniel Bernstein's Miller-Wegman Squeeze (.mw) decompression.
// MWSqueeze is a headerless filter stream with no magic bytes.
type Format struct{}

func (f *Format) ID() string           { return "mw" }
func (f *Format) Name() string         { return "MWSqueeze (Miller-Wegman)" }
func (f *Format) Extensions() []string { return []string{"mw"} }
func (f *Format) Headerless() bool     { return true }

func (f *Format) Probe(_ io.ReaderAt, _ int64) format.ProbeResult {
	// Raw stream with no header or footer signature.
	return format.ProbeResult{}
}

func (f *Format) List(_ io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	name := format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	return []format.Entry{
		{
			Name:           name,
			Size:           -1,
			CompressedSize: size,
			Method:         "Miller-Wegman",
		},
	}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	name := format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	sr := io.NewSectionReader(r, 0, size)
	dec := NewReader(sr, Options{
		EOF:      false,
		Random:   true,
		Blocking: true,
	})
	entry := format.Entry{
		Name:           name,
		Size:           -1,
		CompressedSize: size,
		Method:         "Miller-Wegman",
	}
	return sink.WriteEntry(entry, dec)
}

// Options configures Miller-Wegman stream decoding behavior.
// Default matches upstream squeeze/unsqueeze (-E -r -b).
type Options struct {
	EOF      bool // -e: expect explicit EOF code
	Random   bool // -r: wrap out-of-range codes modulo codeSpace
	Blocking bool // -b: interpret reset/blocking code
}

// Reader decompresses a Miller-Wegman encoded stream without global state.
type Reader struct {
	br         *bufio.Reader
	opts       Options
	inWord     uint64
	inWordBits uint

	started bool
	done    bool
	err     error

	maxCode int
	startCh int
	dict    []int
	stack   []int
	outBuf  []byte
}

// NewReader creates a new Miller-Wegman stream decompressor.
func NewReader(r io.Reader, opts Options) *Reader {
	return &Reader{
		br:      bufio.NewReader(r),
		opts:    opts,
		maxCode: alphabet - 1,
		dict:    make([]int, alphabet, 4096),
		stack:   make([]int, 0, 256),
		outBuf:  make([]byte, 0, 4096),
	}
}

func (r *Reader) Read(p []byte) (int, error) {
	for len(r.outBuf) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		if err := r.step(); err != nil {
			r.err = err
			if len(r.outBuf) > 0 {
				break
			}
			return 0, err
		}
	}

	n := copy(p, r.outBuf)
	r.outBuf = r.outBuf[n:]
	return n, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *Reader) readCode(maxVal int) (int, error) {
	inb := uint(8)
	m := (maxVal + boolToInt(r.opts.EOF) + boolToInt(r.opts.Blocking)) >> 8
	for m > 0 {
		inb++
		m >>= 1
	}

	for inb > r.inWordBits {
		b, err := r.br.ReadByte()
		if err != nil {
			return 0, err
		}
		r.inWord |= uint64(b) << r.inWordBits
		r.inWordBits += 8
	}

	mask := (uint64(1) << inb) - 1
	res := int(r.inWord & mask)
	r.inWord >>= inb
	r.inWordBits -= inb
	return res, nil
}

func (r *Reader) emitCode(ch int) error {
	r.stack = r.stack[:0]
	r.stack = append(r.stack, ch)

	for len(r.stack) > 0 {
		top := r.stack[len(r.stack)-1]
		r.stack = r.stack[:len(r.stack)-1]

		for top >= alphabet {
			if top >= len(r.dict) {
				return fmt.Errorf("mw: invalid dictionary code %d", top)
			}
			if len(r.stack) >= maxStack {
				return errors.New("mw: decode stack overflow")
			}
			r.stack = append(r.stack, r.dict[top])
			if top == alphabet {
				top = r.startCh
			} else {
				top = r.dict[top-1]
			}
		}
		r.outBuf = append(r.outBuf, byte(top))
	}
	return nil
}

func (r *Reader) step() error {
	if !r.started {
		r.maxCode = alphabet - 1
		r.dict = r.dict[:alphabet]

		ch, err := r.readCode(r.maxCode)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if r.opts.EOF {
					return errors.New("mw: EOF not signalled")
				}
				r.done = true
				return io.EOF
			}
			return err
		}

		codeSpace := r.maxCode + boolToInt(r.opts.EOF) + boolToInt(r.opts.Blocking) + 1
		if ch >= codeSpace {
			if r.opts.Random {
				ch %= codeSpace
			} else {
				return errors.New("mw: bad (randomized?) input")
			}
		}

		if r.opts.EOF && ch == r.maxCode+1 {
			r.done = true
			return io.EOF
		}
		if r.opts.Blocking && ch == r.maxCode+boolToInt(r.opts.EOF)+1 {
			// Reset block immediately; next step starts over.
			return nil
		}

		r.startCh = ch
		r.started = true
		return r.emitCode(ch)
	}

	ch, err := r.readCode(r.maxCode)
	if err != nil {
		if errors.Is(err, io.EOF) {
			if r.opts.EOF {
				return errors.New("mw: EOF not signalled")
			}
			r.done = true
			return io.EOF
		}
		return err
	}

	if r.maxCode >= maxDict-1 {
		return errors.New("mw: dictionary size limit exceeded")
	}

	codeSpace := r.maxCode + boolToInt(r.opts.EOF) + boolToInt(r.opts.Blocking) + 1
	if ch >= codeSpace {
		if r.opts.Random {
			ch %= codeSpace
		} else {
			return errors.New("mw: bad (randomized?) input")
		}
	}

	if r.opts.EOF && ch == r.maxCode+1 {
		r.done = true
		return io.EOF
	}
	if r.opts.Blocking && ch == r.maxCode+boolToInt(r.opts.EOF)+1 {
		r.started = false
		return nil
	}

	r.maxCode++
	r.dict = append(r.dict, ch)
	return r.emitCode(ch)
}

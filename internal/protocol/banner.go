package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// MaxPreBannerBytes caps how much login shell noise the CLI discards before the banner.
const MaxPreBannerBytes = 1 << 20

// ErrNoBanner reports that a host agent stream ended before printing BannerLine.
var ErrNoBanner = errors.New("stream ended before the " + BannerLine + " banner")

// ReadBanner discards every stdout byte before BannerLine (docs/04-cli-and-host-protocol.md
// section 4.1) and returns the discarded noise for diagnostics. The banner may follow
// noise on the same line when a ~/.bashrc prints text without a trailing newline.
func ReadBanner(r *bufio.Reader) ([]byte, error) {
	var noise, line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(noise)+len(line) > MaxPreBannerBytes {
				return noise, fmt.Errorf("more than %d bytes of output before the %s banner", MaxPreBannerBytes, BannerLine)
			}
			continue
		}
		if err != nil {
			noise = append(noise, line...)
			if errors.Is(err, io.EOF) {
				return noise, ErrNoBanner
			}
			return noise, fmt.Errorf("%w: %w", ErrNoBanner, err)
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if bytes.HasSuffix(trimmed, []byte(BannerLine)) {
			return append(noise, trimmed[:len(trimmed)-len(BannerLine)]...), nil
		}
		noise = append(noise, line...)
		if len(noise) > MaxPreBannerBytes {
			return noise, fmt.Errorf("more than %d bytes of output before the %s banner", MaxPreBannerBytes, BannerLine)
		}
		line = line[:0]
	}
}

// BannerStripWriter removes the banner line and all output before it from a TTY stream,
// then passes every later byte through unchanged.
type BannerStripWriter struct {
	W       io.Writer
	buf     []byte
	stopped bool
}

// Write buffers output until the banner line ends, then forwards the remainder.
func (b *BannerStripWriter) Write(p []byte) (int, error) {
	if b.stopped {
		return b.W.Write(p)
	}
	b.buf = append(b.buf, p...)
	idx := bytes.Index(b.buf, []byte(BannerLine))
	if idx < 0 {
		if len(b.buf) > MaxPreBannerBytes {
			// Keep only a tail that can still hold a split banner.
			b.buf = append(b.buf[:0], b.buf[len(b.buf)-len(BannerLine):]...)
		}
		return len(p), nil
	}
	rest := b.buf[idx+len(BannerLine):]
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		return len(p), nil
	}
	b.stopped = true
	out := rest[nl+1:]
	b.buf = nil
	if len(out) > 0 {
		if _, err := b.W.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// SawBanner reports whether the banner line has passed through the writer.
func (b *BannerStripWriter) SawBanner() bool { return b.stopped }

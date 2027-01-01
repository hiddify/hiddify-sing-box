package fakehost

import (
	"bytes"
	"strconv"
	"strings"
)

// maxRequestHead is the longest request head that is still rewritten.
const maxRequestHead = 64 << 10

var (
	headEnd        = []byte("\r\n\r\n")
	requestMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH "}
)

type requestState int

const (
	stateHead    requestState = iota // a request head comes next
	stateBody                        // left bytes, then the state in next
	stateChunk                       // the size line of a chunk comes next
	stateTrailer                     // a line after the last chunk comes next
	stateRaw                         // all that comes is passed on as it is
)

// rewriter gives the HTTP/1.x requests of a stream the absolute form of their target, and host as their
// Host.
type rewriter struct {
	host string
	// first is called before the first request, with its User-Agent. nil: for nothing.
	first func(agent string) error

	state   requestState
	next    requestState
	left    int64
	pending []byte // an incomplete head, or an incomplete line, which has been sent already
}

// passes reports whether the next n bytes go out as they are, and counts them.
func (r *rewriter) passes(n int) bool {
	if r.state == stateBody && int64(n) < r.left {
		r.left -= int64(n)
		return true
	}
	return r.state == stateRaw
}

// flush returns an incomplete head.
func (r *rewriter) flush() []byte {
	if r.state != stateHead {
		return nil
	}
	pending := r.pending
	r.pending = nil
	return pending
}

// rewrite appends to out what is to be sent for b.
func (r *rewriter) rewrite(out, b []byte) ([]byte, error) {
	for len(b) > 0 {
		switch r.state {
		case stateHead:
			from := max(len(r.pending)-len(headEnd)+1, 0)
			r.pending = append(r.pending, b...)
			end := bytes.Index(r.pending[from:], headEnd)
			if !isRequest(r.pending) || end < 0 && len(r.pending) > maxRequestHead {
				out = append(out, r.pending...)
				r.pending, r.state = nil, stateRaw
				return out, nil
			}
			if end < 0 {
				return out, nil
			}
			end += from + len(headEnd)
			head := r.pending[:end]
			b = r.pending[end:]
			r.pending = nil
			var err error
			if out, err = r.request(out, head); err != nil {
				return nil, err
			}
		case stateBody:
			n := min(int64(len(b)), r.left)
			out = append(out, b[:n]...)
			b = b[n:]
			if r.left -= n; r.left == 0 {
				r.state = r.next
			}
		case stateChunk, stateTrailer:
			end := bytes.IndexByte(b, '\n') + 1
			if end == 0 {
				end = len(b)
			}
			out = append(out, b[:end]...)
			r.pending = append(r.pending, b[:end]...)
			b = b[end:]
			if r.pending[len(r.pending)-1] == '\n' {
				r.line(string(bytes.TrimSpace(r.pending)))
				r.pending = nil
			} else if len(r.pending) > maxRequestHead {
				r.pending, r.state = nil, stateRaw
			}
		case stateRaw:
			return append(out, b...), nil
		}
	}
	return out, nil
}

// line takes a complete line of a chunked body, which has been sent already.
func (r *rewriter) line(line string) {
	if r.state == stateTrailer {
		if line == "" {
			r.state = stateHead
		}
		return
	}
	size, _, _ := strings.Cut(line, ";")
	n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 62)
	switch {
	case err != nil:
		r.state = stateRaw
	case n == 0:
		r.state = stateTrailer
	default:
		r.state, r.next, r.left = stateBody, stateChunk, int64(n)+2 // with the line end after the chunk
	}
}

// isRequest reports whether b is, or can become, the start of a request.
func isRequest(b []byte) bool {
	for _, method := range requestMethods {
		n := min(len(b), len(method))
		if string(b[:n]) == method[:n] {
			return true
		}
	}
	return false
}

// request appends the rewritten head to out and sets the state for what follows it. Only the target and
// the value of Host are changed.
func (r *rewriter) request(out, head []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimSuffix(string(head), string(headEnd)), "\r\n")
	method, rest, _ := strings.Cut(lines[0], " ")
	target, version, _ := strings.Cut(rest, " ")
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		r.state = stateRaw
		return append(out, head...), nil
	}

	var host, agent, length string
	var upgrade, chunked bool
	for i, line := range lines[1:] {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "host":
			if host == "" {
				host = value
			}
			lines[i+1] = name + ": " + r.host
		case "user-agent":
			agent = value
		case "content-length":
			length = value
		case "transfer-encoding":
			chunked = strings.HasSuffix(strings.ToLower(value), "chunked")
		case "upgrade":
			upgrade = true
		}
	}

	switch {
	case upgrade:
		r.state = stateRaw
	case chunked:
		r.state = stateChunk
	case length != "":
		n, err := strconv.ParseUint(length, 10, 63)
		if err != nil {
			r.state = stateRaw
		} else if n > 0 {
			r.state, r.next, r.left = stateBody, stateHead, int64(n)
		}
	}

	first := r.first
	r.first = nil
	if host == "" {
		return append(out, head...), nil
	}
	if first != nil {
		if err := first(agent); err != nil {
			return nil, err
		}
	}
	switch {
	case strings.HasPrefix(target, "/"):
		target = "http://" + host + target
	case target == "*":
		target = "http://" + host
	}
	lines[0] = method + " " + target + " " + version
	out = append(out, strings.Join(lines, "\r\n")...)
	return append(out, headEnd...), nil
}

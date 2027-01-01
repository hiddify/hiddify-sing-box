// Package fakehost hides the host name of plain HTTP from a filter on the way, as "packets":
// "fakehost2" of the freedom outbound's fragment in GFW-knocker's Xray-core does. A request names its
// real host in the absolute form of its target and an allowed one in its Host header:
//
//	GET http://real.example/path HTTP/1.1
//	Host: allowed.example
//
// A server has to go by the target and ignore Host (RFC 9112, section 3.2.2), a filter that only looks
// for the header reads the allowed name. A usual request to the allowed host can go first on the
// connection, for a filter that judges it by its first request.
//
// It is for HTTP/1.x without TLS, such as WebSocket over port 80 of a CDN that serves both names. All
// else passes unchanged.
//
// Ported from https://github.com/GFW-knocker/Xray-core (proxy/freedom/fakehost.go at 11acd25d7fd8,
// Mozilla Public License 2.0). Changes: it is a net.Conn, whose client may read only after it wrote or
// before it, so whichever of the two comes first takes the answer to the first request.
package fakehost

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// maxFirstAnswer is the longest answer to the first request, head and body.
const maxFirstAnswer = 256 << 10

// firstAnswerTimeout is how long to wait for it.
var firstAnswerTimeout = 7 * time.Second

// Options are the settings of the connections to one server.
type Options struct {
	// Host is the Host of every request.
	Host string
	// FirstRequest is the path of a request sent before the others, none when empty.
	FirstRequest string
}

// Conn is the client's side of a connection.
type Conn struct {
	net.Conn
	options Options

	writeAccess sync.Mutex
	rewriter    rewriter

	// reading is held by who reads from the connection until the first request is over.
	reading chan struct{}
	settled chan struct{} // closed when it is over: answered, failed or not sent at all

	access sync.Mutex
	asked  bool   // the first request is sent
	over   bool   // settled is closed
	rest   []byte // what came after the answer, or before a request was sent
	err    error  // why there was no answer
}

func NewConn(conn net.Conn, options Options) *Conn {
	c := &Conn{Conn: conn, options: options, reading: make(chan struct{}, 1), settled: make(chan struct{})}
	c.rewriter.host = options.Host
	if options.FirstRequest == "" {
		c.settle(nil, nil)
	} else {
		c.rewriter.first = c.sendFirst
	}
	return c
}

func (c *Conn) settle(rest []byte, err error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.over {
		return
	}
	c.over, c.rest, c.err = true, rest, err
	close(c.settled)
}

func (c *Conn) Write(b []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if len(b) == 0 || c.rewriter.passes(len(b)) {
		return c.Conn.Write(b)
	}
	// one write for all of it, so that a head and its body stay together
	out, err := c.rewriter.rewrite(make([]byte, 0, len(b)+512), b)
	if err != nil {
		return 0, err
	}
	if len(out) > 0 {
		if _, err = c.Conn.Write(out); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// CloseWrite sends an incomplete head first, as nothing comes after it.
func (c *Conn) CloseWrite() error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if pending := c.rewriter.flush(); len(pending) > 0 {
		if _, err := c.Conn.Write(pending); err != nil {
			return err
		}
	}
	if closer, isCloser := N.UnwrapWriter(c.Conn).(N.WriteCloser); isCloser {
		return closer.CloseWrite()
	}
	return c.Conn.Close()
}

// sendFirst sends the first request and waits for its answer.
func (c *Conn) sendFirst(agent string) error {
	c.access.Lock()
	if c.over { // the server spoke first
		c.access.Unlock()
		return nil
	}
	c.asked = true
	c.access.Unlock()

	request := "GET " + c.options.FirstRequest + " HTTP/1.1\r\nHost: " + c.options.Host + "\r\n"
	if agent != "" {
		request += "User-Agent: " + agent + "\r\n"
	}
	if _, err := io.WriteString(c.Conn, request+"Accept: */*\r\n\r\n"); err != nil {
		return err
	}
	timer := time.NewTimer(firstAnswerTimeout)
	defer timer.Stop()
	reading := c.reading
	for {
		select {
		case <-c.settled:
			c.access.Lock()
			defer c.access.Unlock()
			return c.err
		case reading <- struct{}{}: // no Read is waiting for the server
			reading = nil
			go func() {
				defer func() { <-c.reading }()
				select {
				case <-c.settled:
				default:
					c.readFirst(nil)
				}
			}()
		case <-timer.C:
			err := E.New("fakehost2: no answer to the first request")
			c.settle(nil, err)
			c.Conn.Close() // ends the read that still waits for it
			return err
		}
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		select {
		case <-c.settled:
			return c.readSettled(b)
		default:
		}
		select {
		case <-c.settled:
		case c.reading <- struct{}{}:
			n, err := c.readBefore(b)
			<-c.reading
			if n > 0 || err != nil {
				return n, err
			}
		}
	}
}

// readSettled reads after the first request is over.
func (c *Conn) readSettled(b []byte) (int, error) {
	c.access.Lock()
	if len(c.rest) > 0 {
		n := copy(b, c.rest)
		c.rest = c.rest[n:]
		c.access.Unlock()
		return n, nil
	}
	err := c.err
	c.access.Unlock()
	if err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

// readBefore waits for the server before the first request is over. It returns nothing when that was
// the answer to it.
func (c *Conn) readBefore(b []byte) (int, error) {
	select {
	case <-c.settled: // while this waited for its turn
		return 0, nil
	default:
	}
	n, err := c.Conn.Read(b)
	c.access.Lock()
	asked := c.asked
	if !asked && n > 0 && !c.over { // without being asked: then no request is sent for it
		c.over = true
		close(c.settled)
	}
	c.access.Unlock()
	if !asked {
		return n, err
	}
	if n == 0 && err != nil {
		c.fail(err)
		return 0, nil
	}
	c.readFirst(bytes.Clone(b[:n]))
	return 0, nil
}

func (c *Conn) fail(err error) {
	c.settle(nil, E.Cause(err, "fakehost2: bad answer to the first request"))
}

// readFirst reads the answer to the first request, which begins with start.
func (c *Conn) readFirst(start []byte) {
	reader := bufio.NewReader(io.LimitReader(io.MultiReader(bytes.NewReader(start), c.Conn), maxFirstAnswer))
	for {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			c.fail(err)
			return
		}
		if response.StatusCode >= 100 && response.StatusCode < 200 {
			continue
		}
		if response.Close {
			c.fail(E.New("the server closes the connection, status ", response.Status))
			return
		}
		if _, err = io.Copy(io.Discard, response.Body); err != nil {
			c.fail(err)
			return
		}
		rest, _ := reader.Peek(reader.Buffered())
		c.settle(bytes.Clone(rest), nil)
		return
	}
}

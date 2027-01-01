package fakehost

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	request = "GET /ws HTTP/1.1\r\nHost: real.example\r\nUser-Agent: agent\r\n\r\n"
	reply   = "HTTP/1.1 101 Switching Protocols\r\n\r\n"
)

// serve answers the requests of one connection in order, and returns what it got.
func serve(conn net.Conn, answers ...string) <-chan string {
	seen := make(chan string, 1)
	go func() {
		var requests []string
		reader := bufio.NewReader(conn)
		for _, answer := range answers {
			r, err := http.ReadRequest(reader)
			if err != nil {
				break
			}
			requests = append(requests, r.Header.Get("User-Agent")+" "+r.RequestURI)
			if _, err = io.WriteString(conn, answer); err != nil {
				break
			}
		}
		seen <- strings.Join(requests, "|")
	}()
	return seen
}

// A client that reads from the start, as net/http does, and one that reads after it wrote, as WebSocket
// does, both get only the answers to their own requests.
func TestH_FirstRequest(t *testing.T) {
	for _, c := range []struct {
		name, answer string
		ok           bool
	}{
		{"length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true},
		{"no body", "HTTP/1.1 204 No Content\r\n\r\n", true},
		{"chunked", "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", true},
		{"early hints", "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n" + strings.Repeat("a", 20000), true},
		{"close", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello", false},
		{"until close", "HTTP/1.1 200 OK\r\n\r\nhello", false},
		{"too long", "HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n" + strings.Repeat("a", maxFirstAnswer), false},
		{"not http", "hello, this is something else\r\n", false},
	} {
		for _, readsFirst := range []bool{false, true} {
			client, server := net.Pipe()
			seen := serve(server, c.answer, reply)
			conn := NewConn(client, Options{Host: "other.example", FirstRequest: "/first"})
			type result struct {
				text string
				err  error
			}
			read := make(chan result, 1)
			readReply := func() {
				got := make([]byte, len(reply))
				n, err := io.ReadFull(conn, got)
				read <- result{string(got[:n]), err}
			}
			if readsFirst {
				go readReply()
				time.Sleep(20 * time.Millisecond)
			}
			_, err := conn.Write([]byte(request))
			if !readsFirst {
				go readReply()
			}
			got := <-read
			if c.ok {
				require.NoError(t, err, c.name)
				require.NoError(t, got.err, c.name)
				require.Equal(t, reply, got.text, c.name)
				require.Equal(t, "agent /first|agent http://real.example/ws", <-seen, c.name)
			} else {
				require.Error(t, err, c.name)
				require.Error(t, got.err, c.name)
				require.Empty(t, got.text, c.name)
			}
			conn.Close()
			server.Close()
		}
	}
}

// A server that speaks first is no HTTP server: nothing is sent to it that the client did not write.
func TestH_ServerFirst(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	conn := NewConn(client, Options{Host: "other.example", FirstRequest: "/first"})
	defer conn.Close()
	go io.WriteString(server, "220 ready\r\n")
	got := make([]byte, 11)
	_, err := io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, "220 ready\r\n", string(got))
	go conn.Write([]byte("HELO example\r\n"))
	got = make([]byte, 14)
	_, err = io.ReadFull(server, got)
	require.NoError(t, err)
	require.Equal(t, "HELO example\r\n", string(got))
}

// No answer ends the connection after the timeout, and Close ends the wait for one, whether a Read waits
// too or not.
func TestH_NoAnswer(t *testing.T) {
	original := firstAnswerTimeout
	t.Cleanup(func() { firstAnswerTimeout = original })
	for _, closes := range []bool{false, true} {
		for _, readsFirst := range []bool{false, true} {
			firstAnswerTimeout = 100 * time.Millisecond
			if closes {
				firstAnswerTimeout = time.Hour
			}
			client, server := net.Pipe()
			go io.Copy(io.Discard, server)
			conn := NewConn(client, Options{Host: "other.example", FirstRequest: "/first"})
			ended := make(chan error, 2)
			want := 1
			if readsFirst {
				want++
				go func() { _, err := conn.Read(make([]byte, 1)); ended <- err }()
				time.Sleep(20 * time.Millisecond)
			}
			go func() { _, err := conn.Write([]byte(request)); ended <- err }()
			if closes {
				time.Sleep(50 * time.Millisecond)
				conn.Close()
			}
			for range want {
				select {
				case err := <-ended:
					require.Error(t, err)
				case <-time.After(3 * time.Second):
					t.Fatal("still waits, closes=", closes, " readsFirst=", readsFirst)
				}
			}
			server.Close()
		}
	}
}

package websocket

import (
	"bytes"
	"crypto/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// 50 并发连接各自握手 + 1024B 回显，复现 scenario 并发模式
func TestWSConcurrentEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				// 服务端：握手后回显
				hdr := make([]byte, 4096)
				n, _ := c.Read(hdr)
				req := string(hdr[:n])
				i := bytes.Index([]byte(req), []byte("Sec-WebSocket-Key: "))
				key := req[i+len("Sec-WebSocket-Key: "):]
				key = key[:strings.IndexByte(key, 13)]
				resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + computeAcceptKey(string(key)) + "\r\n\r\n"
				if _, err := c.Write([]byte(resp)); err != nil {
					c.Close()
					return
				}
				ws, err := newWSFrameConn(c, false)
				if err != nil {
					c.Close()
					return
				}
				buf := make([]byte, 2048)
				for {
					n, err := ws.Read(buf)
					if err != nil {
						c.Close()
						return
					}
					if _, err := ws.Write(buf[:n]); err != nil {
						c.Close()
						return
					}
				}
			}(c)
		}
	}()

	const num = 50
	var wg sync.WaitGroup
	errs := make(chan error, num)
	for i := 0; i < num; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			ws, err := clientHandshake(conn, "localhost", "/")
			if err != nil {
				errs <- err
				return
			}
			payload := make([]byte, 1024)
			rand.Read(payload)
			got := make([]byte, 1024)
			done := make(chan error, 1)
			go func() {
				total := 0
				for total < len(payload) {
					n, err := ws.Read(got[total:])
					if err != nil {
						done <- err
						return
					}
					total += n
				}
				done <- nil
			}()
			if _, err := ws.Write(payload); err != nil {
				errs <- err
				return
			}
			select {
			case err := <-done:
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(payload, got) {
					errs <- bytes.ErrTooLarge
				}
			case <-time.After(5 * time.Second):
				errs <- errTimeout{}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent echo failed: %v", err)
	}
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

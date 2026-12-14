package redirector

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/test/util"
)

// 静默半开连接必须在空闲超时后被回收；有流量的连接不受影响
func TestRedirectorIdleTimeout(t *testing.T) {
	oldIdle := idleTimeoutNanos.Load()
	idleTimeoutNanos.Store(int64(400 * time.Millisecond))
	defer idleTimeoutNanos.Store(oldIdle)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	redir := NewRedirector(ctx)

	l1, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer l1.Close()
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer l2.Close()

	type pipe struct {
		client net.Conn
		in     net.Conn
	}
	establish := func() *pipe {
		client, err := net.Dial("tcp", l1.Addr().String())
		common.Must(err)
		inbound, err := l1.Accept()
		common.Must(err)
		redir.Redirect(&Redirection{RedirectTo: l2.Addr(), InboundConn: inbound})
		return &pipe{client: client, in: inbound}
	}

	// 连接 1：有持续流量，不应被空闲超时切断
	p1 := establish()
	go func() {
		for i := 0; i < 12; i++ {
			if _, err := p1.client.Write([]byte("tick")); err != nil {
				return
			}
			buf := [4]byte{}
			_ = p1.client.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := p1.client.Read(buf[:]); err != nil {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
	}()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l2.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	var fallback net.Conn
	select {
	case fallback = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("fallback dial never arrived")
	}
	go func() {
		buf := [64]byte{}
		for {
			_ = fallback.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := fallback.Read(buf[:]); err != nil {
				return
			}
			fallback.Write(buf[:4])
		}
	}()
	time.Sleep(600 * time.Millisecond) // 远超 idleTimeout，仍在传输故应存活
	if _, err := p1.client.Write([]byte("alive")); err != nil {
		t.Fatalf("active connection should survive idle timeout: %v", err)
	}

	// 连接 2：建立后完全静默，必须在 idleTimeout 量级内被回收
	p2 := establish()
	_ = p2.client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := [8]byte{}
	start := time.Now()
	if _, err := p2.client.Read(buf[:]); err == nil {
		t.Fatal("silent connection must be closed by idle timeout")
	} else if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("idle reclaim too slow: %v", elapsed)
	}
}

// 并发回落超上限时，新连接必须被直接关闭，已建立的连接不受影响
func TestRedirectorConcurrencyCap(t *testing.T) {
	oldCap := maxConcurrentRedirections
	maxConcurrentRedirections = 1
	defer func() { maxConcurrentRedirections = oldCap }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	redir := NewRedirector(ctx)

	l1, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer l1.Close()
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer l2.Close()

	// 第一条连接占满唯一的并发槽
	client1, err := net.Dial("tcp", l1.Addr().String())
	common.Must(err)
	defer client1.Close()
	inbound1, err := l1.Accept()
	common.Must(err)
	redir.Redirect(&Redirection{RedirectTo: l2.Addr(), InboundConn: inbound1})

	fallbackChan := make(chan net.Conn, 1)
	go func() {
		c, err := l2.Accept()
		if err == nil {
			fallbackChan <- c
		}
	}()
	var fallback net.Conn
	select {
	case fallback = <-fallbackChan:
	case <-time.After(3 * time.Second):
		t.Fatal("first redirection never established")
	}
	defer fallback.Close()

	// 第二条连接：槽已满，应立即被关闭
	client2, err := net.Dial("tcp", l1.Addr().String())
	common.Must(err)
	defer client2.Close()
	inbound2, err := l1.Accept()
	common.Must(err)
	redir.Redirect(&Redirection{RedirectTo: l2.Addr(), InboundConn: inbound2})

	_ = client2.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := [8]byte{}
	start := time.Now()
	if _, err := client2.Read(buf[:]); err == nil {
		t.Fatal("over-cap connection must be dropped (closed)")
	} else if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("drop took too long: %v", elapsed)
	}

	// 第一条连接不受影响
	if _, err := client1.Write([]byte("still-ok")); err != nil {
		t.Fatalf("established redirection must survive: %v", err)
	}
}

func TestRedirector(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	redir := NewRedirector(ctx)
	redir.Redirect(&Redirection{
		Dial:        nil,
		RedirectTo:  nil,
		InboundConn: nil,
	})
	var fakeAddr net.Addr
	var fakeConn net.Conn
	redir.Redirect(&Redirection{
		Dial:        nil,
		RedirectTo:  fakeAddr,
		InboundConn: fakeConn,
	})
	redir.Redirect(&Redirection{
		Dial:        nil,
		RedirectTo:  nil,
		InboundConn: fakeConn,
	})
	redir.Redirect(&Redirection{
		Dial:        nil,
		RedirectTo:  fakeAddr,
		InboundConn: nil,
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	conn1, err := net.Dial("tcp", l.Addr().String())
	common.Must(err)
	conn2, err := l.Accept()
	common.Must(err)
	redirAddr, err := net.ResolveTCPAddr("tcp", util.HTTPAddr)
	common.Must(err)
	redir.Redirect(&Redirection{
		Dial:        nil,
		RedirectTo:  redirAddr,
		InboundConn: conn2,
	})
	time.Sleep(time.Second)
	req, err := http.NewRequest("GET", "http://localhost/", nil)
	common.Must(err)
	req.Write(conn1)
	buf := make([]byte, 1024)
	conn1.Read(buf)
	fmt.Println(string(buf))
	if !strings.HasPrefix(string(buf), "HTTP/1.1 200 OK") {
		t.Fail()
	}
	cancel()
	conn1.Close()
	conn2.Close()
}

package shadowsocks

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/core"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/redirector"
	"github.com/p4gefau1t/trojan-go/test/util"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/freedom"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
)

func newSSStack(t *testing.T) (client *Client, server *Server, transportPort string) {
	t.Helper()
	p, err := strconv.ParseInt(util.HTTPPort, 10, 32)
	common.Must(err)

	port := common.PickPort("tcp", "127.0.0.1")
	transportConfig := &transport.Config{
		LocalHost:  "127.0.0.1",
		LocalPort:  port,
		RemoteHost: "127.0.0.1",
		RemotePort: port,
	}
	ctx := config.WithConfig(context.Background(), transport.Name, transportConfig)
	ctx = config.WithConfig(ctx, freedom.Name, &freedom.Config{})
	tcpClient, err := transport.NewClient(ctx, nil)
	common.Must(err)
	tcpServer, err := transport.NewServer(ctx, nil)
	common.Must(err)

	cfg := &Config{
		RemoteHost: "127.0.0.1",
		RemotePort: int(p),
		Shadowsocks: ShadowsocksConfig{
			Enabled:  true,
			Method:   "AES-128-GCM",
			Password: "password",
		},
	}
	ctx = config.WithConfig(ctx, Name, cfg)

	client, err = NewClient(ctx, tcpClient)
	common.Must(err)
	server, err = NewServer(ctx, tcpServer)
	common.Must(err)
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server, strconv.Itoa(port)
}

// 静默连接（不发任何数据）只允许占用自己的校验 goroutine，绝不能阻塞
// 其他正常客户端完成握手（原实现同步试探可被单条静默连接卡死全服）
func TestShadowsocksSilentConnDoesNotBlock(t *testing.T) {
	c, s, port := newSSStack(t)

	// 静默连接：拨到 transport 端口后不发数据
	silent, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	// 静默连接在场的情况下，正常客户端必须能完成握手与数据交换
	done := make(chan error, 1)
	go func() {
		conn1, err := c.DialConn(nil, nil)
		if err != nil {
			done <- err
			return
		}
		conn1.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn1.Write(util.GeneratePayload(1024)); err != nil {
			done <- err
			return
		}
		conn2, err := s.AcceptConn(nil)
		if err != nil {
			done <- err
			return
		}
		conn2.SetDeadline(time.Now().Add(5 * time.Second))
		buf := [1024]byte{}
		if _, err := io.ReadFull(conn2, buf[:]); err != nil {
			done <- err
			return
		}
		conn1.Close()
		conn2.Close()
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("valid handshake blocked by silent conn: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("valid handshake timed out behind silent conn")
	}
}

// 探测超时必须解除 handleConn 的阻塞（超时后走回落路径而非永久等待）
func TestShadowsocksSilentConnProbeTimeout(t *testing.T) {
	old := probeTimeoutNanos.Load()
	probeTimeoutNanos.Store(int64(150 * time.Millisecond))
	defer probeTimeoutNanos.Store(old)

	// 构造最小 Server：回落目标指向本地 raw dest
	destAddr, _, _ := startRawDest(t)
	cipher, err := core.PickCipher("AES-128-GCM", nil, "password")
	common.Must(err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		Cipher:     cipher,
		Redirector: redirector.NewRedirector(ctx),
		redirAddr:  destAddr,
		connChan:   make(chan tunnel.Conn, 4),
		errChan:    make(chan error, 4),
		ctx:        ctx,
		cancel:     cancel,
	}

	client, serverEnd := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleConn(&pipeTunnelConn{Conn: serverEnd})
	}()

	select {
	case <-done:
		// handleConn 已在探测超时后返回（回落/关闭路径）
	case <-time.After(3 * time.Second):
		t.Fatal("handleConn did not return after probe timeout")
	}
}

// pipeTunnelConn 把 net.Pipe 端点适配为 tunnel.Conn（补 Metadata 方法）
type pipeTunnelConn struct {
	net.Conn
}

func (c *pipeTunnelConn) Metadata() *tunnel.Metadata { return nil }

// startRawDest 启动一个原样应答后立即关闭的 TCP 目标（redirector 回落测试用）
func startRawDest(t *testing.T) (net.Addr, chan []byte, func([]byte)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { ln.Close() })
	received := make(chan []byte, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, _ := conn.Read(buf)
				if n > 0 {
					select {
					case received <- buf[:n]:
					default:
					}
				}
			}(conn)
		}
	}()
	return ln.Addr(), received, nil
}

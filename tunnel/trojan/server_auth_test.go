package trojan

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/statistic"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

// newAuthWithUser 构造独立 memory authenticator 并返回 (auth, user)
func newAuthWithUser(t *testing.T, password string, ipLimit int) (statistic.Authenticator, statistic.User) {
	t.Helper()
	ctx := config.WithConfig(context.Background(), memory.Name, &memory.Config{Passwords: nil})
	auth, err := memory.NewAuthenticator(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hash := common.SHA224String(password)
	if err := auth.AddUser(hash); err != nil {
		t.Fatal(err)
	}
	valid, user := auth.AuthUser(hash)
	if !valid {
		t.Fatal("user not found after AddUser")
	}
	user.SetIPLimit(ipLimit)
	return auth, user
}

// addrOverrideConn 覆盖 RemoteAddr：net.Pipe 的 RemoteAddr 是 "pipe"，
// 不含端口，Auth 内的 SplitHostPort 会失败（真实 TCP 连接不存在此问题）
type addrOverrideConn struct {
	net.Conn
	addr net.Addr
}

func (c *addrOverrideConn) RemoteAddr() net.Addr { return c.addr }

// newAuthPipe 构造 net.Pipe 两端，服务端侧包上 RewindConn 并填好 InboundConn
func newAuthPipe(t *testing.T, auth statistic.Authenticator) (client net.Conn, inbound *InboundConn) {
	t.Helper()
	client, serverEnd := net.Pipe()
	serverSide := &addrOverrideConn{
		Conn: serverEnd,
		addr: &net.TCPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 45678},
	}
	rewindConn := common.NewRewindConn(serverSide)
	rewindConn.SetBufferSize(128)
	t.Cleanup(func() {
		client.Close()
		serverEnd.Close()
	})
	inbound = &InboundConn{
		Conn:     rewindConn,
		auth:     auth,
		connID:   common.NewConnID(),
		connTime: time.Now(),
	}
	return client, inbound
}

// sliceWriter 把字节追加进底层 slice
type sliceWriter struct {
	buf *[]byte
}

func (w *sliceWriter) Write(p []byte) (int, error) {
	*w.buf = append(*w.buf, p...)
	return len(p), nil
}

// craftTrojanHeader 组装完整 trojan 请求头：hash + CRLF + metadata + CRLF
func craftTrojanHeader(t *testing.T, password string, cmd tunnel.Command, domain string, port int) []byte {
	t.Helper()
	header := make([]byte, 0, 128)
	header = append(header, common.SHA224String(password)...)
	header = append(header, 0x0d, 0x0a)
	meta := &tunnel.Metadata{
		Command: cmd,
		Address: tunnel.NewAddressFromHostPort("tcp", domain, port),
	}
	if err := meta.WriteTo(&sliceWriter{buf: &header}); err != nil {
		t.Fatal(err)
	}
	header = append(header, 0x0d, 0x0a)
	return header
}

func TestAuthFragmentedHash(t *testing.T) {
	auth, _ := newAuthWithUser(t, "pass1", 0)
	client, inbound := newAuthPipe(t, auth)

	errChan := make(chan error, 1)
	go func() { errChan <- inbound.Auth() }()

	// 56B hash 连同 metadata 分成小片逐片发送，片间留间隔模拟 TCP 分片小包
	header := craftTrojanHeader(t, "pass1", Connect, "example.com", 80)
	for i := 0; i < len(header); i += 16 {
		end := i + 16
		if end > len(header) {
			end = len(header)
		}
		if _, err := client.Write(header[i:end]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	select {
	case err := <-errChan:
		if err != nil {
			t.Fatalf("fragmented hash should pass auth: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("auth timed out")
	}
}

// 半开连接（hash 合法但 metadata 未发完即断开）不得占用 IP 配额名额
func TestAuthHalfOpenNoIPLeak(t *testing.T) {
	auth, user := newAuthWithUser(t, "pass1", 4)

	// conn1 完整握手，占用 1 个名额
	client1, inbound1 := newAuthPipe(t, auth)
	errChan := make(chan error, 1)
	go func() { errChan <- inbound1.Auth() }()
	header := craftTrojanHeader(t, "pass1", Connect, "example.com", 80)
	go func() {
		if _, err := client1.Write(header); err != nil {
			t.Error(err)
		}
	}()
	select {
	case err := <-errChan:
		if err != nil {
			t.Fatalf("valid handshake should pass: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("auth timed out")
	}
	if user.GetIP() != 1 {
		t.Fatalf("expected 1 occupied ip slot, got %d", user.GetIP())
	}

	// conn2 hash 合法但 metadata 发一半即断开：不得泄漏名额
	client2, inbound2 := newAuthPipe(t, auth)
	go func() { _ = inbound2.Auth() }()
	if _, err := client2.Write(header[:len(header)-4]); err != nil {
		t.Fatal(err)
	}
	client2.Close()

	// Auth 会因读到 EOF 而失败，名额必须保持 1
	deadline := time.Now().Add(2 * time.Second)
	for user.GetIP() != 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if user.GetIP() != 1 {
		t.Fatalf("half-open conn leaked ip quota: got %d, want 1", user.GetIP())
	}

	// conn1 关闭后名额释放
	if err := inbound1.Close(); err != nil {
		t.Fatal(err)
	}
	if user.GetIP() != 0 {
		t.Fatalf("expected 0 ip slots after close, got %d", user.GetIP())
	}
}

// 静默连接在鉴权超时后必须失败返回，不得永久挂死 goroutine
func TestAuthSlowlorisTimeout(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	defer func() { handshakeTimeout = old }()

	auth, _ := newAuthWithUser(t, "pass1", 0)
	client, inbound := newAuthPipe(t, auth)
	defer client.Close()

	errChan := make(chan error, 1)
	go func() { errChan <- inbound.Auth() }()

	// 只发 2 个字节然后静默：必须超时失败而不是永远等待
	if _, err := client.Write([]byte("de")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errChan:
		if err == nil {
			t.Fatal("silent conn must fail auth")
		}
		if elapsed := time.Since(time.Now()); elapsed > 2*time.Second {
			t.Fatalf("auth timeout took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("auth did not time out")
	}
}

// 非 hex 首字节（HTTP 方法行）必须快速失败，且错误信息为脱敏 hex 而非原始字节
func TestAuthInvalidHashFastFailAndSanitized(t *testing.T) {
	auth, _ := newAuthWithUser(t, "pass1", 0)
	client, inbound := newAuthPipe(t, auth)
	defer client.Close()

	errChan := make(chan error, 1)
	start := time.Now()
	go func() { errChan <- inbound.Auth() }()

	httpProbe := []byte("GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n")
	go func() {
		// Auth 在前缀判定后即返回，剩余字节无人读取；管道被清理关闭时
		// 写入失败是预期行为，不能在测试结束后再上报
		_, _ = client.Write(httpProbe)
	}()

	select {
	case err := <-errChan:
		if err == nil {
			t.Fatal("http probe must fail auth")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("fast-fail should not wait for handshake timeout")
		}
		msg := err.Error()
		if regexp.MustCompile(`GET|admin|HTTP`).MatchString(msg) {
			t.Fatalf("error message leaks raw input: %q", msg)
		}
		if !regexp.MustCompile(`invalid hash:[0-9a-f]+`).MatchString(msg) {
			t.Fatalf("error message should contain hex-sanitized hash: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("auth did not fast-fail on http probe")
	}
}

// 分发 channel 满时必须关闭连接，不得泄漏
func TestDispatchChannelFullClosesConn(t *testing.T) {
	auth, user := newAuthWithUser(t, "pass1", 0)

	closed := make(chan struct{}, 4)
	cc := &closeFlagConn{Conn: nil, closed: closed}

	newInbound := func() *InboundConn {
		return &InboundConn{
			Conn:     cc,
			auth:     auth,
			user:     user,
			ip:       "127.0.0.1",
			connID:   common.NewConnID(),
			connTime: time.Now(),
			metadata: &tunnel.Metadata{
				Command: Connect,
				Address: tunnel.NewAddressFromHostPort("tcp", "example.com", 80),
			},
		}
	}

	// 容量为 0 的 channel：任何分发都应走 default 分支并关闭连接
	s := &Server{
		connChan:    make(chan tunnel.Conn),
		muxChan:     make(chan tunnel.Conn),
		packetChan:  make(chan tunnel.PacketConn),
		reverseChan: make(chan tunnel.Conn),
	}

	s.dispatchConn(newInbound())
	select {
	case <-closed:
	default:
		t.Fatal("conn must be closed when channel is full")
	}

	// 未知命令同样必须关闭
	cc2 := &closeFlagConn{Conn: nil, closed: closed}
	unknown := newInbound()
	unknown.Conn = cc2
	unknown.metadata.Command = tunnel.Command(0x42)
	s.dispatchConn(unknown)
	select {
	case <-closed:
	default:
		t.Fatal("conn must be closed on unknown command")
	}
}

type closeFlagConn struct {
	net.Conn
	closed chan struct{}
}

func (c *closeFlagConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func (c *closeFlagConn) Close() error {
	select {
	case c.closed <- struct{}{}:
	default:
	}
	return nil
}

type captureLogger struct {
	log.EmptyLogger
	mu    sync.Mutex
	lines []string
}

func (l *captureLogger) record(level string, v ...interface{}) {
	l.mu.Lock()
	l.lines = append(l.lines, level+":"+fmt.Sprint(v...))
	l.mu.Unlock()
}

func (l *captureLogger) Info(v ...interface{})  { l.record("INFO", v...) }
func (l *captureLogger) Warn(v ...interface{})  { l.record("WARN", v...) }
func (l *captureLogger) Error(v ...interface{}) { l.record("ERROR", v...) }

func (l *captureLogger) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.lines))
	copy(out, l.lines)
	return out
}

// TestInboundConnCloseLogTruncatesHash verifies that connection-close INFO logs
// never leak the full 56B credential hash and instead emit only the 8B prefix.
func TestInboundConnCloseLogTruncatesHash(t *testing.T) {
	capLog := &captureLogger{}
	log.RegisterLogger(capLog)
	defer log.RegisterLogger(&log.EmptyLogger{})

	fullHash := common.SHA224String("super-secret-password")
	if len(fullHash) != 56 {
		t.Fatalf("expected 56B SHA-224 hex hash, got %d", len(fullHash))
	}

	auth, _ := newAuthWithUser(t, "super-secret-password", 0)
	client, inbound := newAuthPipe(t, auth)

	errChan := make(chan error, 1)
	go func() { errChan <- inbound.Auth() }()
	header := craftTrojanHeader(t, "super-secret-password", Connect, "example.com", 80)
	if _, err := client.Write(header); err != nil {
		t.Fatal(err)
	}
	if err := <-errChan; err != nil {
		t.Fatalf("auth failed: %v", err)
	}
	if err := inbound.Close(); err != nil {
		t.Fatal(err)
	}

	lines := capLog.snapshot()
	if len(lines) == 0 {
		t.Fatal("expected INFO log on InboundConn.Close")
	}
	wantPrefix := "user=" + fullHash[:8]
	foundPrefix := false
	for _, line := range lines {
		if strings.Contains(line, fullHash) {
			t.Fatalf("log leaks full 56B hash: %q", line)
		}
		if strings.Contains(line, fullHash[:9]) {
			t.Fatalf("log exposes more than 8B hash prefix: %q", line)
		}
		if strings.Contains(line, wantPrefix) {
			foundPrefix = true
		}
	}
	if !foundPrefix {
		t.Fatalf("expected truncated %q in close log, got %v", wantPrefix, lines)
	}
}

func TestHashPrefix(t *testing.T) {
	if got := hashPrefix(""); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
	if got := hashPrefix("abcd"); got != "abcd" {
		t.Fatalf("got %q, want abcd", got)
	}
	if got := hashPrefix("12345678"); got != "12345678" {
		t.Fatalf("got %q, want 12345678", got)
	}
	if got := hashPrefix("1234567890abcdef"); got != "12345678" {
		t.Fatalf("got %q, want 12345678", got)
	}
}

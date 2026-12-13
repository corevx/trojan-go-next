package trojan

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/api"
	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/statistic"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/mux"
	"github.com/p4gefau1t/trojan-go/tunnel/reverse"
)

const (
	MaxPacketSize = 1024 * 8
)

// headerFlushDelay 拨号后若应用层迟迟不写首包，等这么久仍无写入就把裸
// trojan 头冲出去（对端可能在等服务端先发数据，头不发出对端永远读不到）。
const headerFlushDelay = time.Millisecond * 100

const (
	Connect   tunnel.Command = 1
	Associate tunnel.Command = 3
	Reverse   tunnel.Command = 4
	Mux       tunnel.Command = 0x7f
)

type OutboundConn struct {
	// WARNING: do not change the order of these fields.
	// 64-bit fields that use `sync/atomic` package functions
	// must be 64-bit aligned on 32-bit systems.
	// Reference: https://github.com/golang/go/issues/599
	// Solution: https://github.com/golang/go/issues/11891#issuecomment-433623786
	sent uint64
	recv uint64

	metadata          *tunnel.Metadata
	user              statistic.User
	headerWrittenOnce sync.Once
	headerDoneOnce    sync.Once
	headerDone        chan struct{} // 首包写出或连接关闭后关闭，延迟 flush goroutine 据此立即退出
	headerBuf         []byte        // headerWrittenOnce 保护内构建，其后只读
	net.Conn
}

func (c *OutboundConn) Metadata() *tunnel.Metadata {
	return c.metadata
}

// signalHeaderDone 通知延迟 flush goroutine 首包已处理（写出）或连接已关闭；
// headerDone 未初始化（如 UDP 关联连接无 flush goroutine）时为 no-op
func (c *OutboundConn) signalHeaderDone() {
	if c.headerDone == nil {
		return
	}
	c.headerDoneOnce.Do(func() {
		close(c.headerDone)
	})
}

// buildHeaderBuf 构造 trojan 请求头（hash+CRLF+metadata+CRLF），
// 仅在 headerWrittenOnce 保护内调用
func (c *OutboundConn) buildHeaderBuf() []byte {
	hash := c.user.Hash()
	buf := bytes.NewBuffer(make([]byte, 0, MaxPacketSize))
	crlf := []byte{0x0d, 0x0a}
	buf.Write([]byte(hash))
	buf.Write(crlf)
	c.metadata.WriteTo(buf)
	buf.Write(crlf)
	return buf.Bytes()
}

func (c *OutboundConn) WriteHeader(payload []byte) (bool, error) {
	var err error
	written := false
	c.headerWrittenOnce.Do(func() {
		buf := c.buildHeaderBuf()
		c.headerBuf = buf
		if payload != nil {
			buf = append(buf, payload...)
		}
		_, err = c.Conn.Write(buf)
		if err == nil {
			written = true
		}
		c.signalHeaderDone()
	})
	return written, err
}

func (c *OutboundConn) Write(p []byte) (int, error) {
	written, err := c.WriteHeader(p)
	if err != nil {
		return 0, common.NewError("trojan failed to flush header with payload").Base(err)
	}
	if written {
		// 首包随头部一并写出：补记流量统计（原实现漏掉首包字节数，
		// 导致每连接少计一个应用层写入）
		c.user.AddTraffic(len(p), 0)
		atomic.AddUint64(&c.sent, uint64(len(p)))
		return len(p), nil
	}
	n, err := c.Conn.Write(p)
	c.user.AddTraffic(n, 0)
	atomic.AddUint64(&c.sent, uint64(n))
	return n, err
}

// WriteBuffers 支持向量写（writev）：smux 定制版的 sendLoop 会对实现了本
// 方法的底层连接走 scatter-gather 快路径，省去 64KB 帧数据的拼接拷贝。
// 首包经此方法写出时，trojan 头与向量数据合并为一次底层写。返回值为输入
// 向量被消费的字节数（头部字节不计入）
func (c *OutboundConn) WriteBuffers(v [][]byte) (int, error) {
	total := 0
	for _, b := range v {
		total += len(b)
	}
	first := false
	c.headerWrittenOnce.Do(func() {
		first = true
		c.headerBuf = c.buildHeaderBuf()
		v = append([][]byte{c.headerBuf}, v...)
		c.signalHeaderDone()
	})

	n, err := common.WriteBuffers(c.Conn, v)
	accounted := n
	if first {
		accounted -= len(c.headerBuf) // 头部字节不计入应用层流量
	}
	if accounted < 0 {
		accounted = 0
	}
	if accounted > total {
		accounted = total
	}
	if accounted > 0 {
		c.user.AddTraffic(accounted, 0)
		atomic.AddUint64(&c.sent, uint64(accounted))
	}
	consumed := n
	if first {
		consumed -= len(c.headerBuf)
	}
	if consumed < 0 {
		consumed = 0
	}
	if consumed > total {
		consumed = total
	}
	return consumed, err
}

func (c *OutboundConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.user.AddTraffic(0, n)
	atomic.AddUint64(&c.recv, uint64(n))
	return n, err
}

func (c *OutboundConn) Close() error {
	log.Info("connection to", c.metadata, "closed", "sent:", common.HumanFriendlyTraffic(atomic.LoadUint64(&c.sent)), "recv:", common.HumanFriendlyTraffic(atomic.LoadUint64(&c.recv)))
	// 关闭 headerDone：延迟 flush goroutine 可能还在等定时器，立即释放
	c.signalHeaderDone()
	return c.Conn.Close()
}

type Client struct {
	underlay tunnel.Client
	user     statistic.User
	ctx      context.Context
	cancel   context.CancelFunc
}

func (c *Client) Close() error {
	c.cancel()
	return c.underlay.Close()
}

func (c *Client) DialConn(addr *tunnel.Address, overlay tunnel.Tunnel) (tunnel.Conn, error) {
	conn, err := c.underlay.DialConn(addr, &Tunnel{})
	if err != nil {
		return nil, err
	}
	newConn := &OutboundConn{
		Conn:       conn,
		user:       c.user,
		headerDone: make(chan struct{}),
		metadata: &tunnel.Metadata{
			Command: Connect,
			Address: addr,
		},
	}
	if _, ok := overlay.(*mux.Tunnel); ok {
		newConn.metadata.Command = Mux
	}
	if _, ok := overlay.(*reverse.Tunnel); ok {
		newConn.metadata.Command = Reverse
	}

	go func(newConn *OutboundConn) {
		// if the trojan header is still buffered after the delay, the client may expect data from the server
		// so we flush the trojan header. waits on the client context so a
		// closed client doesn't leave this timer-goroutine hanging around.
		// headerDone 在首包写出或连接关闭时立即唤醒本 goroutine 并停掉定时器
		timer := time.NewTimer(headerFlushDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
			newConn.WriteHeader(nil)
		case <-newConn.headerDone:
		case <-c.ctx.Done():
		}
	}(newConn)
	return newConn, nil
}

func (c *Client) DialPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	fakeAddr := &tunnel.Address{
		DomainName:  "UDP_CONN",
		AddressType: tunnel.DomainName,
	}
	conn, err := c.underlay.DialConn(fakeAddr, &Tunnel{})
	if err != nil {
		return nil, err
	}
	return &PacketConn{
		Conn: &OutboundConn{
			Conn:       conn,
			user:       c.user,
			headerDone: make(chan struct{}),
			metadata: &tunnel.Metadata{
				Command: Associate,
				Address: fakeAddr,
			},
		},
	}, nil
}

func NewClient(ctx context.Context, client tunnel.Client) (*Client, error) {
	ctx, cancel := context.WithCancel(ctx)
	auth, err := statistic.NewAuthenticator(ctx, memory.Name)
	if err != nil {
		cancel()
		return nil, err
	}

	cfg := config.FromContext(ctx, Name).(*Config)
	if cfg.API.Enabled {
		go api.RunService(ctx, Name+"_CLIENT", auth)
	}

	var user statistic.User
	for _, u := range auth.ListUsers() {
		user = u
		break
	}
	if user == nil {
		cancel()
		return nil, common.NewError("no valid user found")
	}

	log.Debug("trojan client created")
	return &Client{
		underlay: client,
		ctx:      ctx,
		user:     user,
		cancel:   cancel,
	}, nil
}

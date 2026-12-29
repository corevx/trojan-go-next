package trojan

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/api"
	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/metric"
	"github.com/p4gefau1t/trojan-go/redirector"
	"github.com/p4gefau1t/trojan-go/statistic"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
	"github.com/p4gefau1t/trojan-go/statistic/mysql"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/mux"
	"github.com/p4gefau1t/trojan-go/tunnel/reverse"
)

var (
	connTotal    = metric.RegisterCounter("trojan_connections_total", "Total number of trojan connections accepted")
	connDuration = metric.RegisterHistogram("trojan_connection_duration_seconds", "Connection duration in seconds",
		[]float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600, 1800, 3600})
)

// handshakeTimeout 限制 trojan 鉴权阶段（读 56B hash + CRLF + metadata）的
// 总停留时长：TLS 层移交连接前会清除自己的握手 deadline，这里必须重设，
// 否则慢速/半开连接可无限期占用 per-conn goroutine（Slowloris）。协议层
// 接管后清除。包级变量便于测试注入短超时。
var handshakeTimeout = 30 * time.Second

// sanitizeHash 将客户端提交的任意字节截断后以 hex 记录：原始字节可能含
// 控制字符或伪造的日志行（日志污染），不得直接拼进错误信息
func sanitizeHash(b []byte) string {
	const maxLogged = 16
	if len(b) > maxLogged {
		b = b[:maxLogged]
	}
	return hex.EncodeToString(b)
}

func hashPrefix(hash string) string {
	const maxPrefix = 8
	if len(hash) > maxPrefix {
		return hash[:maxPrefix]
	}
	return hash
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// InboundConn is a trojan inbound connection
type InboundConn struct {
	// WARNING: do not change the order of these fields.
	// 64-bit fields that use `sync/atomic` package functions
	// must be 64-bit aligned on 32-bit systems.
	// Reference: https://github.com/golang/go/issues/599
	// Solution: https://github.com/golang/go/issues/11891#issuecomment-433623786
	sent     uint64
	recv     uint64
	connID   common.ConnID
	connTime time.Time

	net.Conn
	auth     statistic.Authenticator
	user     statistic.User
	hash     string
	metadata *tunnel.Metadata
	ip       string
}

func (c *InboundConn) Metadata() *tunnel.Metadata {
	return c.metadata
}

func (c *InboundConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	atomic.AddUint64(&c.sent, uint64(n))
	c.user.AddTraffic(n, 0)
	return n, err
}

// WriteBuffers 支持向量写：服务端 smux 会话回程帧经此路径走 scatter-gather，
// 并照常记账。返回底层消费的输入向量字节数
func (c *InboundConn) WriteBuffers(v [][]byte) (int, error) {
	n, err := common.WriteBuffers(c.Conn, v)
	if n > 0 {
		atomic.AddUint64(&c.sent, uint64(n))
		c.user.AddTraffic(n, 0)
	}
	return n, err
}

func (c *InboundConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	atomic.AddUint64(&c.recv, uint64(n))
	c.user.AddTraffic(0, n)
	return n, err
}

func (c *InboundConn) Close() error {
	duration := time.Since(c.connTime)
	connDuration.Observe(duration.Seconds())
	if c.metadata != nil {
		log.WithFields(log.Fields{
			"conn_id":  c.connID,
			"user":     hashPrefix(c.hash),
			"remote":   c.Conn.RemoteAddr().String(),
			"target":   c.metadata.Address.String(),
			"sent":     common.HumanFriendlyTraffic(atomic.LoadUint64(&c.sent)),
			"recv":     common.HumanFriendlyTraffic(atomic.LoadUint64(&c.recv)),
			"duration": duration.Round(time.Millisecond),
		}).Info("connection closed")
	}
	if c.user != nil {
		c.user.DelIP(c.ip)
	}
	return c.Conn.Close()
}

func (c *InboundConn) Auth() error {
	// 鉴权全程限时：hash/CRLF/metadata 任一阶段挂起都在超时后被强断
	if err := c.Conn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return common.NewError("trojan failed to set read deadline").Base(err)
	}
	defer func() {
		_ = c.Conn.SetReadDeadline(time.Time{})
	}()

	// 前缀嗅探快速失败：合法 hash 只可能是 hex 字符。HTTP 方法行、裸 CRLF
	// 等非 hex 首字节立即判非法进入回落，不为明显非 trojan 的探测流量
	// 等满 56 字节或干等超时（已读前缀会被 RewindConn 回放给回落层）
	prefix := [4]byte{}
	if _, err := io.ReadFull(c.Conn, prefix[:]); err != nil {
		return common.NewError("failed to read hash").Base(err)
	}
	for _, ch := range prefix {
		if !isHexChar(ch) {
			return common.NewError("invalid hash:" + sanitizeHash(prefix[:]))
		}
	}

	// 56B hash 必须用 ReadFull 聚齐：单次 Read 在 TCP 分片（小包）下只能
	// 读到部分字节，原实现会误判为非法头
	userHash := [56]byte{}
	copy(userHash[:], prefix[:])
	if _, err := io.ReadFull(c.Conn, userHash[len(prefix):]); err != nil {
		return common.NewError("failed to read hash").Base(err)
	}

	valid, user := c.auth.AuthUser(string(userHash[:]))
	if !valid {
		return common.NewError("invalid hash:" + sanitizeHash(userHash[:]))
	}
	c.hash = string(userHash[:])
	c.user = user

	ip, _, err := net.SplitHostPort(c.Conn.RemoteAddr().String())
	if err != nil {
		return common.NewError("failed to parse host:" + c.Conn.RemoteAddr().String()).Base(err)
	}

	crlf := [2]byte{}
	if _, err := io.ReadFull(c.Conn, crlf[:]); err != nil {
		return common.NewError("failed to read crlf").Base(err)
	}

	c.metadata = &tunnel.Metadata{}
	if err := c.metadata.ReadFrom(c.Conn); err != nil {
		return common.NewError("failed to read metadata").Base(err)
	}

	if _, err := io.ReadFull(c.Conn, crlf[:]); err != nil {
		return common.NewError("failed to read crlf").Base(err)
	}

	// IP 配额在 hash、CRLF、metadata 全部读取校验成功后才占用：此前的
	// 任何失败路径（半开连接、分片、超时）都不会泄漏配额名额，无需回滚
	c.ip = ip
	if !user.AddIP(ip) {
		return common.NewError("ip limit reached")
	}
	return nil
}

// UserHash exposes the hash of the authenticated user so identity-aware
// upper tunnels (reverse) can enforce per-user ACLs without a dependency
// on this package
func (c *InboundConn) UserHash() string {
	return c.hash
}

// Server is a trojan tunnel server
type Server struct {
	auth        statistic.Authenticator
	redir       *redirector.Redirector
	redirAddr   *tunnel.Address
	underlay    tunnel.Server
	connChan    chan tunnel.Conn
	muxChan     chan tunnel.Conn
	reverseChan chan tunnel.Conn
	packetChan  chan tunnel.PacketConn
	ctx         context.Context
	cancel      context.CancelFunc
}

func (s *Server) Close() error {
	s.cancel()
	return s.underlay.Close()
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.underlay.AcceptConn(&Tunnel{})
		if err != nil { // Closing
			log.Error(common.NewError("trojan failed to accept conn").Base(err))
			select {
			case <-s.ctx.Done():
				return
			default:
			}
			continue
		}
		go func(conn tunnel.Conn) {
			defer func() {
				if r := recover(); r != nil {
					log.Error(common.NewError("panic in trojan acceptLoop goroutine").Base(fmt.Errorf("%v", r)))
				}
			}()
			rewindConn := common.NewRewindConn(conn)
			rewindConn.SetBufferSize(128)
			defer rewindConn.StopBuffering()

			inboundConn := &InboundConn{
				Conn:     rewindConn,
				auth:     s.auth,
				connID:   common.NewConnID(),
				connTime: time.Now(),
			}
			connTotal.Inc()

			if err := inboundConn.Auth(); err != nil {
				rewindConn.Rewind()
				rewindConn.StopBuffering()
				log.Warn(common.NewError("connection with invalid trojan header from " + rewindConn.RemoteAddr().String()).Base(err))
				s.redir.Redirect(&redirector.Redirection{
					RedirectTo:  s.redirAddr,
					InboundConn: rewindConn,
				})
				return
			}

			rewindConn.StopBuffering()
			s.dispatchConn(inboundConn)
		}(conn)
	}
}

// dispatchConn 按命令类型把已通过鉴权的连接分发给上层 channel；channel
// 满时必须关闭连接（Close 释放 IP 配额并关闭底层连接），防止无人认领的
// 连接把配额锁死
func (s *Server) dispatchConn(inboundConn *InboundConn) {
	switch inboundConn.metadata.Command {
	case Connect:
		if inboundConn.metadata.DomainName == "MUX_CONN" {
			select {
			case s.muxChan <- inboundConn:
				log.Debug("mux(r) connection")
			default:
				log.Warn(common.NewError("mux channel full, dropping connection"))
				inboundConn.Close()
			}
		} else {
			select {
			case s.connChan <- inboundConn:
				log.Debug("normal trojan connection")
			default:
				log.Warn(common.NewError("conn channel full, dropping connection"))
				inboundConn.Close()
			}
		}

	case Associate:
		select {
		case s.packetChan <- &PacketConn{
			Conn: inboundConn,
		}:
			log.Debug("trojan udp connection")
		default:
			log.Warn(common.NewError("packet channel full, dropping connection"))
			inboundConn.Close()
		}
	case Reverse:
		select {
		case s.reverseChan <- inboundConn:
			log.Debug("reverse connection")
		default:
			log.Warn(common.NewError("reverse channel full, dropping connection"))
			inboundConn.Close()
		}
	case Mux:
		select {
		case s.muxChan <- inboundConn:
			log.Debug("mux connection")
		default:
			log.Warn(common.NewError("mux channel full, dropping connection"))
			inboundConn.Close()
		}
	default:
		log.Error(common.NewError(fmt.Sprintf("unknown trojan command %d", inboundConn.metadata.Command)))
		inboundConn.Close()
	}
}

func (s *Server) AcceptConn(nextTunnel tunnel.Tunnel) (tunnel.Conn, error) {
	switch nextTunnel.(type) {
	case *mux.Tunnel:
		select {
		case t := <-s.muxChan:
			return t, nil
		case <-s.ctx.Done():
			return nil, common.NewError("trojan client closed")
		}
	case *reverse.Tunnel:
		select {
		case t := <-s.reverseChan:
			return t, nil
		case <-s.ctx.Done():
			return nil, common.NewError("trojan client closed")
		}
	default:
		select {
		case t := <-s.connChan:
			return t, nil
		case <-s.ctx.Done():
			return nil, common.NewError("trojan client closed")
		}
	}
}

func (s *Server) AcceptPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	select {
	case t := <-s.packetChan:
		return t, nil
	case <-s.ctx.Done():
		return nil, common.NewError("trojan client closed")
	}
}

func NewServer(ctx context.Context, underlay tunnel.Server) (*Server, error) {
	cfg := config.FromContext(ctx, Name).(*Config)
	ctx, cancel := context.WithCancel(ctx)

	// TODO replace this dirty code
	var auth statistic.Authenticator
	var err error
	if cfg.MySQL.Enabled {
		log.Debug("mysql enabled")
		auth, err = statistic.NewAuthenticator(ctx, mysql.Name)
	} else {
		log.Debug("auth by config file")
		auth, err = statistic.NewAuthenticator(ctx, memory.Name)
	}
	if err != nil {
		cancel()
		return nil, common.NewError("trojan failed to create authenticator")
	}

	if cfg.API.Enabled {
		go api.RunService(ctx, Name+"_SERVER", auth)
	}

	redirAddr := tunnel.NewAddressFromHostPort("tcp", cfg.RemoteHost, cfg.RemotePort)
	s := &Server{
		underlay:    underlay,
		auth:        auth,
		redirAddr:   redirAddr,
		connChan:    make(chan tunnel.Conn, 32),
		muxChan:     make(chan tunnel.Conn, 32),
		reverseChan: make(chan tunnel.Conn, 32),
		packetChan:  make(chan tunnel.PacketConn, 32),
		ctx:         ctx,
		cancel:      cancel,
		redir:       redirector.NewRedirector(ctx),
	}

	if !cfg.DisableHTTPCheck {
		redirConn, err := net.Dial("tcp", redirAddr.String())
		if err != nil {
			cancel()
			return nil, common.NewError("invalid redirect address. check your http server: " + redirAddr.String()).Base(err)
		}
		redirConn.Close()
	}

	go s.acceptLoop()
	log.Debug("trojan server created")
	return s, nil
}

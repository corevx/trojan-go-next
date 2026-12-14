package shadowsocks

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/core"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/redirector"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

// probeTimeoutNanos 单条连接解密试探阶段的读超时（原子 nanos：handleConn
// goroutine 并发读取，普通包级变量存在 data race；可注入便于测试用短超时）。
// 静默/慢速连接到期被强断（走回落），防止 per-conn goroutine 无限期挂死。
var probeTimeoutNanos atomic.Int64

func init() {
	probeTimeoutNanos.Store(int64(30 * time.Second))
}

type Server struct {
	core.Cipher
	*redirector.Redirector
	underlay  tunnel.Server
	redirAddr net.Addr
	connChan  chan tunnel.Conn
	errChan   chan error
	ctx       context.Context
	cancel    context.CancelFunc
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.underlay.AcceptConn(&Tunnel{})
		if err != nil {
			select {
			case <-s.ctx.Done():
				return
			default:
				log.Error(common.NewError("shadowsocks failed to accept connection from underlying tunnel").Base(err))
				continue
			}
		}
		go s.handleConn(conn)
	}
}

// handleConn 异步校验单条连接：解密试探成功后投递 connChan，失败则回落
// redirector。校验在独立 goroutine 内进行，任何单条静默连接都不会阻塞
// acceptLoop（原实现同步试探，一条静默连接即可卡死整个进程接收新连接）
func (s *Server) handleConn(conn tunnel.Conn) {
	defer func() {
		if r := recover(); r != nil {
			log.Error(common.NewError("panic in shadowsocks handleConn goroutine").Base(fmt.Errorf("%v", r)))
			conn.Close()
		}
	}()
	rewindConn := common.NewRewindConn(conn)
	rewindConn.SetBufferSize(1024)
	defer rewindConn.StopBuffering()

	if err := conn.SetReadDeadline(time.Now().Add(time.Duration(probeTimeoutNanos.Load()))); err != nil {
		conn.Close()
		return
	}

	// try to read something from this connection
	buf := [1024]byte{}
	testConn := s.Cipher.StreamConn(rewindConn)
	if _, err := testConn.Read(buf[:]); err != nil {
		// we are under attack
		log.Error(common.NewError("shadowsocks failed to decrypt").Base(err))
		_ = conn.SetReadDeadline(time.Time{})
		rewindConn.Rewind()
		rewindConn.StopBuffering()
		s.Redirect(&redirector.Redirection{
			RedirectTo:  s.redirAddr,
			InboundConn: rewindConn,
		})
		// 保持既有语义：非法连接令下一次 AcceptConn 返回错误（调用方
		// 据此记录并继续）；errChan 满时丢弃，不阻塞校验 goroutine
		select {
		case s.errChan <- common.NewError("invalid aead payload").Base(err):
		default:
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	rewindConn.Rewind()
	rewindConn.StopBuffering()

	// 回放嗅探字节后重建 AEAD 流：首次试探消耗的明文无法恢复，重放原始
	// 字节给全新 StreamConn 是既定协议行为。回放完毕后嗅探缓冲由
	// RewindReader 的惰性释放逻辑回收（StopBuffering 已置位）
	aeadConn := s.Cipher.StreamConn(rewindConn)
	select {
	case s.connChan <- &Conn{
		aeadConn: aeadConn,
		Conn:     conn,
	}:
	case <-s.ctx.Done():
		log.Debug("shadowsocks server closing, discarding conn")
		conn.Close()
	}
}

func (s *Server) AcceptConn(overlay tunnel.Tunnel) (tunnel.Conn, error) {
	select {
	case conn := <-s.connChan:
		return conn, nil
	case err := <-s.errChan:
		return nil, err
	case <-s.ctx.Done():
		return nil, common.NewError("shadowsocks server closed")
	}
}

func (s *Server) AcceptPacket(t tunnel.Tunnel) (tunnel.PacketConn, error) {
	panic("not supported")
}

func (s *Server) Close() error {
	s.cancel()
	return s.underlay.Close()
}

func NewServer(ctx context.Context, underlay tunnel.Server) (*Server, error) {
	cfg := config.FromContext(ctx, Name).(*Config)
	cipher, err := core.PickCipher(cfg.Shadowsocks.Method, nil, cfg.Shadowsocks.Password)
	if err != nil {
		return nil, common.NewError("invalid shadowsocks cipher").Base(err)
	}
	if cfg.RemoteHost == "" {
		return nil, common.NewError("invalid shadowsocks redirection address")
	}
	if cfg.RemotePort == 0 {
		return nil, common.NewError("invalid shadowsocks redirection port")
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Server{
		underlay:   underlay,
		Cipher:     cipher,
		Redirector: redirector.NewRedirector(ctx),
		redirAddr:  tunnel.NewAddressFromHostPort("tcp", cfg.RemoteHost, cfg.RemotePort),
		connChan:   make(chan tunnel.Conn, 32),
		errChan:    make(chan error, 16),
		ctx:        ctx,
		cancel:     cancel,
	}
	go s.acceptLoop()
	log.Debug("shadowsocks server created")
	return s, nil
}

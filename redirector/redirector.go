package redirector

import (
	"context"
	"io"
	"net"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
)

// 回落路径的防护参数。以原子 nanos 存放：service goroutine 会并发读取，
// 普通包级变量存在 data race；包级可写便于测试注入短超时/小并发上限。
var (
	// defaultDialTimeoutNanos 回落拨号超时：目标端口不可达时快速失败，
	// 不让探测连接无限期挂在拨号阶段
	defaultDialTimeoutNanos atomic.Int64
	// idleTimeoutNanos 回落转发的滚动空闲超时：任一方向超过该时长无流量
	// 即断开，防止半开连接永久占用 FD 与 goroutine。取值须大于常见 HTTP
	// keep-alive 空闲上限（nginx 默认 75s），避免误杀正常空闲连接
	idleTimeoutNanos atomic.Int64
	// maxConcurrentRedirections 回落并发上限：超限的探测连接直接关闭，
	// 防止探测洪水耗尽 FD 与后台连接
	maxConcurrentRedirections = 256
)

func init() {
	defaultDialTimeoutNanos.Store(int64(10 * time.Second))
	idleTimeoutNanos.Store(int64(120 * time.Second))
}

// idleTimeout 回落空闲超时，测试可注入覆盖
func idleTimeout() time.Duration {
	return time.Duration(idleTimeoutNanos.Load())
}

type Dial func(net.Addr) (net.Conn, error)

func defaultDial(addr net.Addr) (net.Conn, error) {
	d := net.Dialer{Timeout: time.Duration(defaultDialTimeoutNanos.Load())}
	return d.Dial("tcp", addr.String())
}

// idleTimeoutConn 每次读写前把对应方向的绝对 deadline 刷新为 now+idleTimeout，
// 实现滚动空闲超时：有流量就续期，静默超时即断
type idleTimeoutConn struct {
	net.Conn
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(idleTimeout()))
	return c.Conn.Read(p)
}

func (c *idleTimeoutConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(idleTimeout()))
	return c.Conn.Write(p)
}

type Redirection struct {
	Dial
	RedirectTo  net.Addr
	InboundConn net.Conn
}

type Redirector struct {
	ctx             context.Context
	redirectionChan chan *Redirection
	sem             chan struct{}
}

func (r *Redirector) Redirect(redirection *Redirection) {
	select {
	case r.redirectionChan <- redirection:
		log.Debug("redirect request")
	case <-r.ctx.Done():
		log.Debug("exiting")
	}
}

func (r *Redirector) worker() {
	for {
		select {
		case redirection := <-r.redirectionChan:
			// 并发回落满载时直接关闭新探测连接，不排队：排队只会让洪水
			// 场景下的资源占用滚雪球
			select {
			case r.sem <- struct{}{}:
			default:
				if isNonNilConn(redirection.InboundConn) {
					_ = redirection.InboundConn.Close()
				}
				log.Warn("too many concurrent redirections, dropping connection")
				continue
			}
			go func(redirection *Redirection) {
				defer func() { <-r.sem }()
				r.handle(redirection)
			}(redirection)
		case <-r.ctx.Done():
			log.Debug("shutting down redirector")
			return
		}
	}
}

func isNonNilConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Slice, reflect.Interface, reflect.Func:
		return !v.IsNil()
	default:
		return true
	}
}

func (r *Redirector) handle(redirection *Redirection) {
	if !isNonNilConn(redirection.InboundConn) {
		log.Error("nil inbound conn")
		return
	}
	defer redirection.InboundConn.Close()
	if redirection.RedirectTo == nil || reflect.ValueOf(redirection.RedirectTo).IsNil() {
		log.Error("nil redirection addr")
		return
	}
	if redirection.Dial == nil {
		redirection.Dial = defaultDial
	}
	log.Warn("redirecting connection from", redirection.InboundConn.RemoteAddr(), "to", redirection.RedirectTo.String())
	outboundConn, err := redirection.Dial(redirection.RedirectTo)
	if err != nil {
		log.Error(common.NewError("failed to redirect to target address").Base(err))
		return
	}
	defer outboundConn.Close()

	// 双向转发套上滚动空闲超时；上下行均包装避免 deadline 相互覆盖
	inbound := &idleTimeoutConn{Conn: redirection.InboundConn}
	outbound := &idleTimeoutConn{Conn: outboundConn}

	errChan := make(chan error, 2)
	copyConn := func(a, b net.Conn) {
		_, err := io.Copy(a, b)
		errChan <- err
	}
	go copyConn(outbound, inbound)
	go copyConn(inbound, outbound)
	select {
	case err := <-errChan:
		if err != nil {
			log.Error(common.NewError("failed to redirect").Base(err))
		}
		log.Info("redirection done")
	case <-r.ctx.Done():
		log.Debug("exiting")
		return
	}
}

func NewRedirector(ctx context.Context) *Redirector {
	r := &Redirector{
		ctx:             ctx,
		redirectionChan: make(chan *Redirection, 64),
		sem:             make(chan struct{}, maxConcurrentRedirections),
	}
	go r.worker()
	return r
}

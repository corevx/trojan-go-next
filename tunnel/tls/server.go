package tls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/redirector"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/tls/fingerprint"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
	"github.com/p4gefau1t/trojan-go/tunnel/websocket"
)

// handshakeTimeout 限制单条入站连接在「TLS 握手 + HTTP 请求行读取」阶段的
// 总停留时长：静默连接（不发 ClientHello / 发半个 / 握手完成但不发请求）
// 到期被强断，防止 per-conn goroutine 永久卡死。协议层接管前会清除 deadline。
// 包级变量便于测试注入短超时。
var handshakeTimeout = 30 * time.Second

func parseTLSVersion(v string) uint16 {
	switch strings.ToLower(v) {
	case "1.3":
		return tls.VersionTLS13
	case "1.2":
		return tls.VersionTLS12
	case "1.1":
		log.Warn("tls version 1.1 is deprecated (RFC 8996) and will be removed in a future release; migrate to TLS 1.2+ as soon as possible")
		return tls.VersionTLS11
	default:
		log.Warn("unknown tls version " + v + ", defaulting to TLS 1.2")
		return tls.VersionTLS12
	}
}

// Server is a tls server
type Server struct {
	fallbackAddress    *tunnel.Address
	verifySNI          bool
	sni                string
	alpn               []string
	PreferServerCipher bool
	keyPair            []tls.Certificate
	keyPairLock        sync.RWMutex
	// tlsConfig is built once at NewServer and shared by all connections:
	// per-connection configs would give each handshake its own session
	// ticket key space, silently breaking session resumption.
	tlsConfig     *tls.Config
	httpResp      []byte
	cipherSuite   []uint16
	sessionTicket bool
	curve         []tls.CurveID
	keyLogger     io.WriteCloser
	minTLSVersion uint16
	connChan      chan tunnel.Conn
	wsChan        chan tunnel.Conn
	redir         *redirector.Redirector
	ctx           context.Context
	cancel        context.CancelFunc
	underlay      tunnel.Server
	nextHTTP      int32
	portOverrider map[string]int
}

func (s *Server) Close() error {
	s.cancel()
	if s.keyLogger != nil {
		s.keyLogger.Close()
	}
	return s.underlay.Close()
}

func isDomainNameMatched(pattern string, domainName string) bool {
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[2:]
		domainPrefixLen := len(domainName) - len(suffix) - 1
		return strings.HasSuffix(domainName, suffix) && domainPrefixLen > 0 && !strings.Contains(domainName[:domainPrefixLen], ".")
	}
	return pattern == domainName
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.underlay.AcceptConn(&Tunnel{})
		if err != nil {
			select {
			case <-s.ctx.Done():
			default:
				// the underlay's context is independent of ours: its normal
				// shutdown must not kill the whole process (log.Fatal here
				// raced on windows and crashed the test binary) — log and
				// stop accepting instead
				log.Error(common.NewError("transport accept error").Base(err))
			}
			return
		}
		go func(conn net.Conn) {
			defer func() {
				if r := recover(); r != nil {
					log.Error(common.NewError("panic in tls acceptLoop goroutine").Base(fmt.Errorf("%v", r)))
				}
			}()
			// ------------------------ WAR ZONE ----------------------------

			handshakeRewindConn := common.NewRewindConn(conn)
			handshakeRewindConn.SetBufferSize(2048)
			// 静默连接保护：握手 + HTTP 请求读取阶段限时，防止不发
			// ClientHello（或握手后不发请求）的连接永久卡死本 goroutine。
			// RewindConn 内嵌 net.Conn，SetDeadline 直接透传到底层连接。
			handshakeRewindConn.SetDeadline(time.Now().Add(handshakeTimeout))

			tlsConn := tls.Server(handshakeRewindConn, s.tlsConfig)
			err = tlsConn.Handshake()
			handshakeRewindConn.StopBuffering()

			if err != nil {
				if strings.Contains(err.Error(), "first record does not look like a TLS handshake") {
					// not a valid tls client hello
					handshakeRewindConn.Rewind()
					log.Error(common.NewError("failed to perform tls handshake with " + tlsConn.RemoteAddr().String() + ", redirecting").Base(err))
					switch {
					case s.fallbackAddress != nil:
						// fallback 会话不受握手限时约束
						handshakeRewindConn.SetDeadline(time.Time{})
						s.redir.Redirect(&redirector.Redirection{
							InboundConn: handshakeRewindConn,
							RedirectTo:  s.fallbackAddress,
						})
					case s.httpResp != nil:
						handshakeRewindConn.Write(s.httpResp)
						handshakeRewindConn.Close()
					default:
						handshakeRewindConn.Close()
					}
				} else {
					// in other cases, simply close it
					tlsConn.Close()
					log.Error(common.NewError("tls handshake failed").Base(err))
				}
				return
			}

			log.Info("tls connection from", conn.RemoteAddr())
			// 握手已成功：回落判定点已过，握手层缓冲里的 ClientHello
			// 副本是死数据，释放 2KB 嗅探缓冲防其随连接常驻（#6）。
			// 之后 tlsConn 经此 conn 的读写直接透传底层连接，行为不变。
			handshakeRewindConn.Release()
			state := tlsConn.ConnectionState()
			log.Trace("tls handshake", tls.CipherSuiteName(state.CipherSuite), state.DidResume, state.NegotiatedProtocol)

			// we use a real http header parser to mimic a real http server
			rewindConn := common.NewRewindConn(tlsConn)
			rewindConn.SetBufferSize(1024)
			// 握手已完成，为 HTTP 请求读取阶段重置完整时限
			handshakeRewindConn.SetDeadline(time.Now().Add(handshakeTimeout))
			r := bufio.NewReader(rewindConn)
			httpReq, err := http.ReadRequest(r)
			rewindConn.Rewind()
			rewindConn.StopBuffering()
			// 协议识别完毕，后续 trojan/websocket 层自管超时，清除 deadline
			handshakeRewindConn.SetDeadline(time.Time{})
			if err != nil {
				// this is not a http request. pass it to trojan protocol layer for further inspection
				select {
				case s.connChan <- &transport.Conn{
					Conn: rewindConn,
				}:
				case <-s.ctx.Done():
					log.Debug("tls server closing, discarding conn")
					rewindConn.Close()
					return
				}
			} else {
				if atomic.LoadInt32(&s.nextHTTP) != 1 {
					// there is no websocket layer waiting for connections, redirect it
					log.Error("incoming http request, but no websocket server is listening")
					s.redir.Redirect(&redirector.Redirection{
						InboundConn: rewindConn,
						RedirectTo:  s.fallbackAddress,
					})
					return
				}
				// this is a http request, pass it to websocket protocol layer
				log.Debug("http req: ", httpReq)
				select {
				case s.wsChan <- &transport.Conn{
					Conn: rewindConn,
				}:
				case <-s.ctx.Done():
					log.Debug("tls server closing, discarding conn")
					rewindConn.Close()
					return
				}
			}
		}(conn)
	}
}

func (s *Server) AcceptConn(overlay tunnel.Tunnel) (tunnel.Conn, error) {
	if _, ok := overlay.(*websocket.Tunnel); ok {
		atomic.StoreInt32(&s.nextHTTP, 1)
		log.Debug("next proto http")
		// websocket overlay
		select {
		case conn := <-s.wsChan:
			return conn, nil
		case <-s.ctx.Done():
			return nil, common.NewError("transport server closed")
		}
	}
	// trojan overlay
	select {
	case conn := <-s.connChan:
		return conn, nil
	case <-s.ctx.Done():
		return nil, common.NewError("transport server closed")
	}
}

func (s *Server) AcceptPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	panic("not supported")
}

func (s *Server) checkKeyPairLoop(checkRate time.Duration, keyPath string, certPath string, password string) {
	var lastKeyBytes, lastCertBytes []byte
	// stat 快照：绝大多数检查周期里文件并无变化，先 Stat 比对 size/mtime，
	// 无变化则跳过整份证书文件的读取与解析；有变化时仍做字节比对兜底
	// （touch 等只改 mtime 不改内容的场景不触发重载）
	var lastKeyStat, lastCertStat os.FileInfo
	ticker := time.NewTicker(checkRate)
	defer ticker.Stop()

	statUnchanged := func(keyInfo, certInfo os.FileInfo) bool {
		return lastKeyStat != nil && lastCertStat != nil &&
			keyInfo.ModTime().Equal(lastKeyStat.ModTime()) && keyInfo.Size() == lastKeyStat.Size() &&
			certInfo.ModTime().Equal(lastCertStat.ModTime()) && certInfo.Size() == lastCertStat.Size()
	}

	for {
		// wait at the top of the loop so that error paths below, which use
		// continue, are also paced by the ticker instead of spinning
		select {
		case <-ticker.C:
		case <-s.ctx.Done():
			log.Debug("exiting")
			return
		}

		log.Debug("checking cert...")
		keyInfo, err := os.Stat(keyPath)
		if err != nil {
			log.Error(common.NewError("tls failed to check key").Base(err))
			continue
		}
		certInfo, err := os.Stat(certPath)
		if err != nil {
			log.Error(common.NewError("tls failed to check cert").Base(err))
			continue
		}
		if statUnchanged(keyInfo, certInfo) {
			continue
		}

		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			log.Error(common.NewError("tls failed to check key").Base(err))
			continue
		}
		certBytes, err := os.ReadFile(certPath)
		if err != nil {
			log.Error(common.NewError("tls failed to check cert").Base(err))
			continue
		}
		if bytes.Equal(keyBytes, lastKeyBytes) && bytes.Equal(lastCertBytes, certBytes) {
			// mtime/size 变了但内容没变（touch）：仅推进快照，不重载
			lastKeyStat = keyInfo
			lastCertStat = certInfo
			continue
		}

		log.Info("new key pair detected")
		keyPair, err := loadKeyPair(keyPath, certPath, password)
		if err != nil {
			log.Error(common.NewError("tls failed to load new key pair").Base(err))
			continue
		}
		s.keyPairLock.Lock()
		s.keyPair = []tls.Certificate{*keyPair}
		s.keyPairLock.Unlock()
		lastKeyBytes = keyBytes
		lastCertBytes = certBytes
		lastKeyStat = keyInfo
		lastCertStat = certInfo
	}
}

func loadKeyPair(keyPath string, certPath string, password string) (*tls.Certificate, error) {
	if password != "" {
		keyFile, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, common.NewError("failed to load key file").Base(err)
		}
		keyBlock, _ := pem.Decode(keyFile)
		if keyBlock == nil {
			return nil, common.NewError("failed to decode key file").Base(err)
		}
		log.Warn("encrypted private keys (RFC 1423) are insecure, consider migrating to PKCS#8 format")
		decryptedKey, err := x509.DecryptPEMBlock(keyBlock, []byte(password)) //nolint:staticcheck // SA1019 - no replacement available yet
		if err != nil {
			return nil, common.NewError("failed to decrypt key").Base(err)
		}

		certFile, err := os.ReadFile(certPath)
		certBlock, _ := pem.Decode(certFile)
		if certBlock == nil {
			return nil, common.NewError("failed to decode cert file").Base(err)
		}

		keyPair, err := tls.X509KeyPair(certBlock.Bytes, decryptedKey)
		if err != nil {
			return nil, err
		}
		keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
		if err != nil {
			return nil, common.NewError("failed to parse leaf certificate").Base(err)
		}

		return &keyPair, nil
	}
	keyPair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, common.NewError("failed to load key pair").Base(err)
	}
	keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return nil, common.NewError("failed to parse leaf certificate").Base(err)
	}
	return &keyPair, nil
}

// NewServer creates a tls layer server
func NewServer(ctx context.Context, underlay tunnel.Server) (*Server, error) {
	cfg := config.FromContext(ctx, Name).(*Config)

	var fallbackAddress *tunnel.Address
	var httpResp []byte
	if cfg.TLS.FallbackPort != 0 {
		if cfg.TLS.FallbackHost == "" {
			cfg.TLS.FallbackHost = cfg.RemoteHost
			log.Warn("empty tls fallback address")
		}
		fallbackAddress = tunnel.NewAddressFromHostPort("tcp", cfg.TLS.FallbackHost, cfg.TLS.FallbackPort)
		fallbackConn, err := net.Dial("tcp", fallbackAddress.String())
		if err != nil {
			return nil, common.NewError("invalid fallback address").Base(err)
		}
		fallbackConn.Close()
	} else {
		log.Warn("empty tls fallback port")
		if cfg.TLS.HTTPResponseFileName != "" {
			httpRespBody, err := os.ReadFile(cfg.TLS.HTTPResponseFileName)
			if err != nil {
				return nil, common.NewError("invalid response file").Base(err)
			}
			httpResp = httpRespBody
		} else {
			log.Warn("empty tls http response")
		}
	}

	keyPair, err := loadKeyPair(cfg.TLS.KeyPath, cfg.TLS.CertPath, cfg.TLS.KeyPassword)
	if err != nil {
		return nil, common.NewError("tls failed to load key pair").Base(err)
	}

	// Validate certificate expiry
	if keyPair.Leaf != nil {
		now := time.Now()
		if now.After(keyPair.Leaf.NotAfter) {
			return nil, common.NewError(fmt.Sprintf("tls certificate expired on %s", keyPair.Leaf.NotAfter.Format("2006-01-02")))
		}
		daysUntilExpiry := keyPair.Leaf.NotAfter.Sub(now).Hours() / 24
		log.WithFields(log.Fields{
			"subject":    keyPair.Leaf.Subject.CommonName,
			"not_before": keyPair.Leaf.NotBefore.Format("2006-01-02"),
			"not_after":  keyPair.Leaf.NotAfter.Format("2006-01-02"),
			"days_left":  int(daysUntilExpiry),
		}).Info("tls certificate loaded")
		if daysUntilExpiry < 30 {
			log.Warn(fmt.Sprintf("tls certificate expires in %.0f days", daysUntilExpiry))
		}
	}

	// Parse minimum TLS version
	minVersion := uint16(tls.VersionTLS12) // default to TLS 1.2
	if cfg.TLS.MinTLSVersion != "" {
		minVersion = parseTLSVersion(cfg.TLS.MinTLSVersion)
	}

	var keyLogger io.WriteCloser
	if cfg.TLS.KeyLogPath != "" {
		log.Warn("tls key logging activated. USE OF KEY LOGGING COMPROMISES SECURITY. IT SHOULD ONLY BE USED FOR DEBUGGING.")
		file, err := os.OpenFile(cfg.TLS.KeyLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, common.NewError("failed to open key log file").Base(err)
		}
		keyLogger = file
	}

	var cipherSuite []uint16
	if len(cfg.TLS.Cipher) != 0 {
		cipherSuite = fingerprint.ParseCipher(strings.Split(cfg.TLS.Cipher, ":"))
	}

	ctx, cancel := context.WithCancel(ctx)
	server := &Server{
		underlay:           underlay,
		fallbackAddress:    fallbackAddress,
		httpResp:           httpResp,
		verifySNI:          cfg.TLS.VerifyHostName,
		sni:                cfg.TLS.SNI,
		alpn:               cfg.TLS.ALPN,
		PreferServerCipher: cfg.TLS.PreferServerCipher,
		sessionTicket:      cfg.TLS.ReuseSession,
		connChan:           make(chan tunnel.Conn, 32),
		wsChan:             make(chan tunnel.Conn, 32),
		redir:              redirector.NewRedirector(ctx),
		keyPair:            []tls.Certificate{*keyPair},
		keyLogger:          keyLogger,
		cipherSuite:        cipherSuite,
		minTLSVersion:      minVersion,
		ctx:                ctx,
		cancel:             cancel,
	}

	// one shared config for all connections: session ticket keys live in the
	// tls.Config instance, so per-connection configs would make every ticket
	// issued under one connection useless to the next (resumption never works)
	server.tlsConfig = &tls.Config{
		MinVersion:               minVersion,
		CipherSuites:             cipherSuite,
		PreferServerCipherSuites: cfg.TLS.PreferServerCipher,
		SessionTicketsDisabled:   !cfg.TLS.ReuseSession,
		NextProtos:               cfg.TLS.ALPN,
		KeyLogWriter:             keyLogger,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			server.keyPairLock.RLock()
			defer server.keyPairLock.RUnlock()
			sni := server.keyPair[0].Leaf.Subject.CommonName
			dnsNames := server.keyPair[0].Leaf.DNSNames
			if server.sni != "" {
				sni = server.sni
			}
			matched := isDomainNameMatched(sni, hello.ServerName)
			for _, name := range dnsNames {
				if isDomainNameMatched(name, hello.ServerName) {
					matched = true
					break
				}
			}
			if server.verifySNI && !matched {
				return nil, common.NewError("sni mismatched: " + hello.ServerName + ", expected: " + sni + " or one of " + strings.Join(dnsNames, ", "))
			}
			return &server.keyPair[0], nil
		},
	}

	go server.acceptLoop()
	if cfg.TLS.CertCheckRate > 0 {
		go server.checkKeyPairLoop(
			time.Second*time.Duration(cfg.TLS.CertCheckRate),
			cfg.TLS.KeyPath,
			cfg.TLS.CertPath,
			cfg.TLS.KeyPassword,
		)
	}

	log.Debug("tls server created")
	return server, nil
}

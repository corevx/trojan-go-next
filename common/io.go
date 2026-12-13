package common

import (
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/p4gefau1t/trojan-go/log"
)

type RewindReader struct {
	mu         sync.Mutex
	rawReader  io.Reader
	buf        []byte
	bufReadIdx int
	rewound    bool
	buffering  bool
	bufferSize int
	// fastPath 为 true 时 Read 直接无锁透传 rawReader：嗅探已终结
	// （StopBuffering 且未回放、回放完毕已清理、或 Release）后置位。
	// Rewind 会将其复位，重新走加锁回放路径
	fastPath atomic.Bool
}

func (r *RewindReader) Read(p []byte) (int, error) {
	if r.fastPath.Load() {
		// 稳态快路径：嗅探/回放阶段已终结，缓冲已无用途，
		// 绕过互斥锁直接透传底层 reader
		return r.rawReader.Read(p)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.rewound {
		if len(r.buf) > r.bufReadIdx {
			n := copy(p, r.buf[r.bufReadIdx:])
			r.bufReadIdx += n
			return n, nil
		}
		r.rewound = false // all buffering content has been read
		// 嗅探阶段结束（StopBuffering 已停追加）且回放数据已全部交付：
		// 缓冲副本再无用途，释放底层数组，避免嗅探缓冲随连接常驻。
		// buffering 仍在开启（未 StopBuffering）时保留 buf，维持
		// 「回放完毕后可再次 Rewind」的原有契约（见 TestBufferedReader）。
		if !r.buffering {
			r.buf = nil
			r.bufReadIdx = 0
			r.fastPath.Store(true)
		}
	}
	n, err := r.rawReader.Read(p)
	if r.buffering {
		// 硬上限：缓冲超过 bufferSize*32（如 tls 2KB→64KB、trojan 128B→4KB）
		// 后停止追加，防恶意超大请求把嗅探缓冲撑到不可控。超限部分直接
		// 透传不进缓冲；已缓冲前缀仍可 Rewind 回放（回放内容截断为前缀）
		if hardCap := r.bufferSize * 32; len(r.buf)+n <= hardCap {
			r.buf = append(r.buf, p[:n]...)
		} else {
			r.buffering = false
			log.Debug("rewind buffer hard cap reached, buffering stopped")
		}
	}
	return n, err
}

func (r *RewindReader) ReadByte() (byte, error) {
	buf := [1]byte{}
	_, err := r.Read(buf[:])
	return buf[0], err
}

func (r *RewindReader) Discard(n int) (int, error) {
	buf := [128]byte{}
	if n < 128 {
		return r.Read(buf[:n])
	}
	for discarded := 0; discarded+128 < n; discarded += 128 {
		_, err := r.Read(buf[:])
		if err != nil {
			return discarded, err
		}
	}
	if rest := n % 128; rest != 0 {
		return r.Read(buf[:rest])
	}
	return n, nil
}

func (r *RewindReader) Rewind() {
	r.mu.Lock()
	if r.bufferSize == 0 {
		panic("no buffer")
	}
	// 退出无锁快路径：回放期间 Read 必须重新走加锁路径消费 buf。
	// tls 回退路径存在「StopBuffering 后 Rewind」的合法顺序，因此
	// fastPath 只在确认不会回放时置位，这里必须复位
	r.fastPath.Store(false)
	r.rewound = true
	r.bufReadIdx = 0
	r.mu.Unlock()
}

func (r *RewindReader) StopBuffering() {
	r.mu.Lock()
	r.buffering = false
	// 未处于回放状态时，嗅探阶段已彻底终结且缓冲内容不会再增长：
	// 后续 Read 全部走无锁透传（tls 回退路径的「之后 Rewind」会复位
	// fastPath 并回放保留的 buf，语义不变）
	if !r.rewound {
		r.fastPath.Store(true)
	}
	r.mu.Unlock()
}

// Release 释放嗅探缓冲的底层数组。仅在已 StopBuffering 且缓冲内容确认
// 不会再被 Rewind 回放时调用（嗅探决策已完成、缓冲内容是死数据的场景，
// 如 TLS 握手成功后握手层缓冲中残留的 ClientHello 副本）。
// 与回放完毕的惰性释放不同，本方法不要求经历过 Rewind；调用后 Read
// 直接透传 rawReader，行为不变。
func (r *RewindReader) Release() {
	r.mu.Lock()
	if r.buffering {
		r.mu.Unlock()
		panic("release while buffering")
	}
	r.buf = nil
	r.bufReadIdx = 0
	r.fastPath.Store(true)
	r.mu.Unlock()
}

func (r *RewindReader) SetBufferSize(size int) {
	r.mu.Lock()
	if size == 0 { // disable buffering
		if !r.buffering {
			panic("reader is disabled")
		}
		r.buffering = false
		r.buf = nil
		r.bufReadIdx = 0
		r.bufferSize = 0
	} else {
		if r.buffering {
			panic("reader is buffering")
		}
		r.buffering = true
		r.bufReadIdx = 0
		r.bufferSize = size
		r.buf = make([]byte, 0, size)
	}
	r.mu.Unlock()
}

type RewindConn struct {
	net.Conn
	*RewindReader
}

func (c *RewindConn) Read(p []byte) (int, error) {
	return c.RewindReader.Read(p)
}

func NewRewindConn(conn net.Conn) *RewindConn {
	return &RewindConn{
		Conn: conn,
		RewindReader: &RewindReader{
			rawReader: conn,
		},
	}
}

// WriteBuffers 将字节向量聚合写出：目标是 TCP 连接时 net.Buffers 走 writev
// 系统调用（scatter-gather），避免向量拼接的整块拷贝；其他 Writer 退化为
// 逐段拷贝写。供隧道层的 WriteBuffers 向量写路径共用
func WriteBuffers(w io.Writer, v [][]byte) (int, error) {
	b := net.Buffers(v)
	n, err := b.WriteTo(w)
	return int(n), err
}

type StickyWriter struct {
	rawWriter   io.Writer
	writeBuffer []byte
	MaxBuffered int
}

func (w *StickyWriter) Write(p []byte) (int, error) {
	if w.MaxBuffered > 0 {
		w.MaxBuffered--
		w.writeBuffer = append(w.writeBuffer, p...)
		if w.MaxBuffered != 0 {
			return len(p), nil
		}
		w.MaxBuffered = 0
		_, err := w.rawWriter.Write(w.writeBuffer)
		w.writeBuffer = nil
		return len(p), err
	}
	return w.rawWriter.Write(p)
}

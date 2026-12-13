package shadowtls

import (
	"net"
	"testing"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
)

func TestIsRestrictedIP(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":        true,
		"::1":              true,
		"10.0.0.1":         true,
		"172.16.0.9":       true,
		"192.168.1.1":      true,
		"169.254.169.254":  true, // cloud metadata
		"0.0.0.0":          true,
		"fe80::1":          true,
		"fc00::1":          true,
		"224.0.0.1":        true,
		"ff02::1":          true,
		"8.8.8.8":          false,
		"1.2.3.4":          false,
		"2606:4700:4700::1111": false,
	}
	for addr, want := range cases {
		if got := isRestrictedIP(net.ParseIP(addr)); got != want {
			t.Errorf("isRestrictedIP(%s) = %v, want %v", addr, got, want)
		}
	}
	if !isRestrictedIP(nil) {
		t.Error("nil ip must be restricted")
	}
}

func TestRestrictControlRejectsLoopback(t *testing.T) {
	err := restrictControl("tcp", "127.0.0.1:443", nil)
	if _, ok := err.(*restrictedTargetError); !ok {
		t.Fatalf("loopback must be rejected, got %v", err)
	}
	if err := restrictControl("tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("public ip must pass, got %v", err)
	}
}

// 未认证连接的 SNI 派生目标命中受限段（IP 字面量或解析到受限段的域名）时，
// 必须回落到配置真站而不是按 SNI 拨号 —— 防 SSRF 探测内网/元数据服务
func TestSSRFFallbackRestrictedSNI(t *testing.T) {
	cases := []struct {
		sni  string
		note string
	}{
		{"127.0.0.1", "loopback literal"},
		{"169.254.169.254", "cloud metadata"},
		{"10.1.2.3", "rfc1918"},
		{"::1", "ipv6 loopback"},
		{"localhost", "domain resolving to loopback"},
	}
	for _, tc := range cases {
		t.Run(tc.sni+"/"+tc.note, func(t *testing.T) {
			destAddr, received, send := rawDest(t)
			server := newTestServer(t, false, []user{{Name: "u1", Password: "pw"}}, destAddr)
			server.wildcard = wildcardSNIAll

			client := runHandleConn(t, server)
			// 无签名 ClientHello：verifyClientHello 必失败 → relayFallback
			ch := craftClientHello(tc.sni)
			if _, err := client.Write(ch); err != nil {
				t.Fatal(err)
			}

			// 连接必须被中继到配置真站（而非 SNI 指定的内网目标）
			select {
			case got := <-received:
				if !bytesHasPrefix(got, ch) {
					t.Fatal("client hello must be relayed verbatim to configured dest")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("fallback relay did not reach configured dest")
			}

			go send([]byte("REAL-SITE-OK"))
			_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 32)
			n, err := client.Read(buf)
			if err != nil || string(buf[:n]) != "REAL-SITE-OK" {
				t.Fatalf("probe should receive real-site bytes, got %q err %v", buf[:n], err)
			}
		})
	}
}

// dialDest 直测：受限 SNI 目标在未认证时回落配置真站；wildcard=off 时 SNI
// 不参与目标选择
func TestDialDestRestrictedSNIReturnsDest(t *testing.T) {
	destAddr, _, _ := rawDest(t)
	server := newTestServer(t, false, []user{{Name: "u1", Password: "pw"}}, destAddr)
	server.wildcard = wildcardSNIAll

	conn, err := server.dialDest("127.0.0.1", false)
	common.Must(err)
	if remote := conn.RemoteAddr().String(); remote != destAddr {
		conn.Close()
		t.Fatalf("restricted sni must fall back to dest %s, dialed %s", destAddr, remote)
	}
	conn.Close()

	// wildcard=off：恒用配置真站，SNI 完全不参与选择
	server.wildcard = wildcardSNIOff
	conn2, err := server.dialDest("10.9.9.9", false)
	common.Must(err)
	defer conn2.Close()
	if remote := conn2.RemoteAddr().String(); remote != destAddr {
		t.Fatalf("wildcard=off must dial configured dest, dialed %s", remote)
	}
}

func bytesHasPrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range prefix {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

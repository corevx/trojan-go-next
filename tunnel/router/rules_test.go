package router

import (
	"net"
	"regexp"
	"sync"
	"testing"

	v2router "github.com/v2fly/v2ray-core/v4/app/router"

	"github.com/p4gefau1t/trojan-go/tunnel"
)

// 域名 Trie 语义与旧 HasSuffix+标签边界判定对齐
func TestDomainTrieSemantics(t *testing.T) {
	r := newCompiledRules()
	for _, d := range []string{"google.com", "com", "example.co.uk"} {
		r.addDomainRule(Proxy, &v2router.Domain{Type: v2router.Domain_Domain, Value: d})
	}

	cases := map[string]bool{
		"google.com":         true,
		"www.google.com":     true, // 旧实现 idx==0 或标签边界 ✓
		"com":                true,
		"xcom":               false, // 非标签边界，不得命中
		"notgoogle.com":      true,  // 规则 "com" 以标签边界命中 *.com（旧实现同此行为）
		"example.co.uk":      true,
		"deep.example.co.uk": true,
		"co.uk":              false, // 规则是 example.co.uk，co.uk 不含
		"uk":                 false,
	}
	for domain, want := range cases {
		if got := r.matchDomain(domain); (got == Proxy) != want {
			t.Errorf("matchDomain(%q) = %d, want hit=%v", domain, got, want)
		}
	}
}

// 策略顺序：Block 优先于 Bypass 优先于 Proxy（首中即返，与旧实现一致）
func TestPolicyOrdering(t *testing.T) {
	r := newCompiledRules()
	r.addDomainRule(Proxy, &v2router.Domain{Type: v2router.Domain_Domain, Value: "bad.com"})
	r.addDomainRule(Block, &v2router.Domain{Type: v2router.Domain_Full, Value: "bad.com"})
	if got := r.matchDomain("bad.com"); got != Block {
		t.Fatalf("block must take precedence, got %d", got)
	}

	r2 := newCompiledRules()
	r2.addDomainRule(Proxy, &v2router.Domain{Type: v2router.Domain_Plain, Value: "kw"})
	r2.addDomainRule(Bypass, &v2router.Domain{Type: v2router.Domain_Full, Value: "other.com"})
	if got := r2.matchDomain("sub.kw.com"); got != Proxy {
		t.Fatalf("keyword hit expected proxy, got %d", got)
	}
	// full 规则以小写入库；目标统一小写匹配（DNS 名称大小写不敏感，
	// RFC 4343）——大写目标同样命中，属有意的行为修正
	if got := r2.matchDomain("OTHER.com"); got != Bypass {
		t.Fatalf("lowercased target must hit full rule, got %d", got)
	}

	// regex 启动期预编译，运行期命中
	r3 := newCompiledRules()
	r3.addDomainRule(Block, &v2router.Domain{Type: v2router.Domain_Regex, Value: `^ads\d+\.example\.com$`})
	if got := r3.matchDomain("ads123.example.com"); got != Block {
		t.Fatalf("regex must hit, got %d", got)
	}
	if got := r3.matchDomain("ads.example.com"); got != -1 {
		t.Fatalf("regex must not hit, got %d", got)
	}
}

// IP 规则：v4/v6 家族区分 + 前缀包含
func TestIPRules(t *testing.T) {
	r := newCompiledRules()
	r.addCIDRRule(Proxy, &v2router.CIDR{Ip: net.ParseIP("192.168.0.0"), Prefix: 16})
	r.addCIDRRule(Block, &v2router.CIDR{Ip: net.ParseIP("10.0.0.0"), Prefix: 8})
	r.addCIDRRule(Bypass, &v2router.CIDR{Ip: net.ParseIP("2001:db8::"), Prefix: 32})

	if got := r.matchIP(net.ParseIP("192.168.5.5")); got != Proxy {
		t.Fatalf("192.168.5.5 expected proxy, got %d", got)
	}
	if got := r.matchIP(net.ParseIP("10.1.2.3")); got != Block {
		t.Fatalf("10.1.2.3 expected block, got %d", got)
	}
	if got := r.matchIP(net.ParseIP("2001:db8::1")); got != Bypass {
		t.Fatalf("2001:db8::1 expected bypass, got %d", got)
	}
	if got := r.matchIP(net.ParseIP("192.169.1.1")); got != -1 {
		t.Fatalf("192.169.1.1 expected miss, got %d", got)
	}
	if got := r.matchIP(net.ParseIP("11.0.0.1")); got != -1 {
		t.Fatalf("v4 target must not hit v6 prefix, got %d", got)
	}
	if got := r.matchIP(nil); got != -1 {
		t.Fatalf("nil ip expected miss, got %d", got)
	}
}

// DNS 缓存：localhost 解析成功、缓存生效、并发请求（防惊群）全部返回
func TestDNSCache(t *testing.T) {
	ip1, err := resolveIPWithCache("localhost")
	if err != nil {
		t.Skip("localhost not resolvable on this host:", err)
	}
	if ip1 == nil {
		t.Fatal("nil ip")
	}

	dnsMu.Lock()
	_, cached := dnsCache["localhost"]
	dnsMu.Unlock()
	if !cached {
		t.Fatal("localhost must be cached after first resolve")
	}

	ip2, err := resolveIPWithCache("localhost")
	if err != nil || !ip1.Equal(ip2) {
		t.Fatalf("cached resolve mismatch: %v vs %v err %v", ip1, ip2, err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, err := resolveIPWithCache("localhost")
			if err != nil || ip == nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent resolve failed: %v", err)
	}
}

// 万级规则基准：新引擎 vs 旧线性实现（同语义参考实现）
func buildBenchRules(b *testing.B) (*compiledRules, []*v2router.Domain, []*v2router.CIDR) {
	b.Helper()
	r := newCompiledRules()
	var legacyDomains []*v2router.Domain
	var legacyCIDRs []*v2router.CIDR
	for i := 0; i < 3000; i++ {
		d := &v2router.Domain{Type: v2router.Domain_Domain, Value: "site" + itoa(i) + ".example.com"}
		r.addDomainRule(Proxy, d)
		legacyDomains = append(legacyDomains, d)
		f := &v2router.Domain{Type: v2router.Domain_Full, Value: "full" + itoa(i) + ".example.com"}
		r.addDomainRule(Proxy, f)
		legacyDomains = append(legacyDomains, f)
		k := &v2router.Domain{Type: v2router.Domain_Plain, Value: "kw" + itoa(i)}
		r.addDomainRule(Bypass, k)
		legacyDomains = append(legacyDomains, k)
		re := &v2router.Domain{Type: v2router.Domain_Regex, Value: `^ads` + itoa(i) + `\.example\.(com|net)$`}
		r.addDomainRule(Block, re)
		legacyDomains = append(legacyDomains, re)
		c := &v2router.CIDR{Ip: net.ParseIP("10." + itoa(i%256) + ".0.0"), Prefix: 16}
		r.addCIDRRule(Block, c)
		legacyCIDRs = append(legacyCIDRs, c)
	}
	return r, legacyDomains, legacyCIDRs
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := ""
	for i > 0 {
		digits = string(rune('0'+i%10)) + digits
		i /= 10
	}
	return digits
}

func BenchmarkRouteLookup10kNew(b *testing.B) {
	r, _, _ := buildBenchRules(b)
	targets := make([]*tunnel.Address, 0, 1000)
	for i := 0; i < 1000; i++ {
		switch i % 4 {
		case 0:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.DomainName, DomainName: "sub.site" + itoa(i%3000) + ".example.com"})
		case 1:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.DomainName, DomainName: "kw" + itoa(i%3000) + "-suffix.com"})
		case 2:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.DomainName, DomainName: "ads" + itoa(i%3000) + ".example.com"})
		case 3:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.IPv4, IP: net.ParseIP("10." + itoa(i%256) + ".3.4")})
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		addr := targets[i%len(targets)]
		if addr.AddressType == tunnel.DomainName {
			r.matchDomain(addr.DomainName)
		} else {
			r.matchIP(addr.IP)
		}
	}
}

// matchDomainLegacy 旧线性实现（运行时 Compile + IPNet 分配）的等价参考
func matchDomainLegacy(list []*v2router.Domain, target string) bool {
	for _, d := range list {
		switch d.GetType() {
		case v2router.Domain_Full:
			if d.GetValue() == target {
				return true
			}
		case v2router.Domain_Domain:
			domain := d.GetValue()
			if len(target) >= len(domain) {
				idx := len(target) - len(domain)
				if target[idx:] == domain && (idx == 0 || target[idx-1] == '.') {
					return true
				}
			}
		case v2router.Domain_Plain:
			if contains(target, d.GetValue()) {
				return true
			}
		case v2router.Domain_Regex:
			if matchesRegex(d.GetValue(), target) {
				return true
			}
		}
	}
	return false
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func matchesRegex(pattern, target string) bool {
	// 与旧实现等价的每次编译
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(target)
}

func BenchmarkRouteLookup10kLegacy(b *testing.B) {
	_, legacyDomains, legacyCIDRs := buildBenchRules(b)
	targets := make([]*tunnel.Address, 0, 1000)
	for i := 0; i < 1000; i++ {
		switch i % 4 {
		case 0:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.DomainName, DomainName: "sub.site" + itoa(i%3000) + ".example.com"})
		case 1:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.DomainName, DomainName: "kw" + itoa(i%3000) + "-suffix.com"})
		case 2:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.DomainName, DomainName: "ads" + itoa(i%3000) + ".example.com"})
		case 3:
			targets = append(targets, &tunnel.Address{AddressType: tunnel.IPv4, IP: net.ParseIP("10." + itoa(i%256) + ".3.4")})
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		addr := targets[i%len(targets)]
		if addr.AddressType == tunnel.DomainName {
			matchDomainLegacy(legacyDomains, addr.DomainName)
		} else {
			matchIPLegacy(legacyCIDRs, addr.IP)
		}
	}
}

// matchIPLegacy 旧实现的 CIDRMask+IPNet 分配版本
func matchIPLegacy(list []*v2router.CIDR, target net.IP) bool {
	isIPv6 := true
	length := net.IPv6len
	if target.To4() != nil {
		length = net.IPv4len
		isIPv6 = false
	}
	for _, c := range list {
		n := int(c.GetPrefix())
		mask := net.CIDRMask(n, 8*length)
		cidrIP := net.IP(c.GetIp())
		if cidrIP.To4() != nil {
			if isIPv6 {
				continue
			}
		} else {
			if !isIPv6 {
				continue
			}
		}
		subnet := &net.IPNet{IP: cidrIP.Mask(mask), Mask: mask}
		if subnet.Contains(target) {
			return true
		}
	}
	return false
}

package router

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	v2router "github.com/v2fly/v2ray-core/v4/app/router"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

// ---------------------------------------------------------------------------
// 编译期规则结构：启动期把全部规则预编译成免分配的查找结构，运行期不再
// 有 regexp.Compile / net.IPNet 堆分配。
// 匹配语义与旧实现逐字节对齐：策略外层循环（Block→Bypass→Proxy 首中即返），
// 策略内 full/domain/plain/regex 任意命中即返回该策略。
// ---------------------------------------------------------------------------

// domainPolicy 单策略的域名规则集
type domainPolicy struct {
	full    map[string]struct{} // Domain_Full：完整域名（存小写）
	trie    *domainTrieNode     // Domain_Domain：反转标签 Trie（后缀+标签边界匹配）
	keyword []string            // Domain_Plain：Contains 子串匹配（保持原大小写敏感语义）
	regex   []*regexp.Regexp    // Domain_Regex/regexp:：启动期预编译
}

func (d *domainPolicy) empty() bool {
	return len(d.full) == 0 && len(d.trie.children) == 0 &&
		len(d.keyword) == 0 && len(d.regex) == 0
}

// domainTrieNode 反转标签 Trie：google.com 插入为 根→com→google，
// google 节点标记 terminal。语义等价于旧实现的 HasSuffix+「标签边界」
// 判定（idx==0 或前一位是 '.'）
type domainTrieNode struct {
	children map[string]*domainTrieNode
	terminal bool // 该节点是某条规则的末标签
}

func newDomainTrie() *domainTrieNode {
	return &domainTrieNode{}
}

func (n *domainTrieNode) insert(domain string) {
	labels := strings.Split(domain, ".")
	node := n
	for i := len(labels) - 1; i >= 0; i-- {
		child := node.children[labels[i]]
		if child == nil {
			child = newDomainTrie()
			if node.children == nil {
				node.children = make(map[string]*domainTrieNode)
			}
			node.children[labels[i]] = child
		}
		node = child
	}
	node.terminal = true
}

// lookup 从最右标签逐级向左走，途中遇到 terminal 节点即命中（目标以
// 该规则为后缀且标签边界对齐）；仅走到非 terminal 中间节点不算命中
func (n *domainTrieNode) lookup(domain string) bool {
	labels := strings.Split(domain, ".")
	node := n
	for i := len(labels) - 1; i >= 0; i-- {
		child := node.children[labels[i]]
		if child == nil {
			return false
		}
		if child.terminal {
			return true
		}
		node = child
	}
	return false
}

// compiledRules 全部路由规则的编译产物
type compiledRules struct {
	policyDomains [3]*domainPolicy
	prefixes      [3][]netip.Prefix
}

func newCompiledRules() *compiledRules {
	r := &compiledRules{}
	for i := range r.policyDomains {
		r.policyDomains[i] = &domainPolicy{
			full: make(map[string]struct{}),
			trie: newDomainTrie(),
		}
	}
	return r
}

func (r *compiledRules) addDomainRule(policy int, d *v2router.Domain) {
	pd := r.policyDomains[policy]
	switch d.GetType() {
	case v2router.Domain_Full:
		pd.full[strings.ToLower(d.GetValue())] = struct{}{}
	case v2router.Domain_Domain:
		pd.trie.insert(strings.ToLower(d.GetValue()))
	case v2router.Domain_Plain:
		pd.keyword = append(pd.keyword, d.GetValue())
	case v2router.Domain_Regex:
		re, err := regexp.Compile(d.GetValue())
		if err != nil {
			log.Error("invalid regex", d.GetValue())
			return
		}
		pd.regex = append(pd.regex, re)
	default:
		log.Debug("unknown rule type:", d.GetType().String())
	}
}

// addCIDRRule 将 v2router.CIDR 预解析为 netip.Prefix（消除运行时
// CIDRMask/IPNet 堆分配）；非法前缀跳过并告警
func (r *compiledRules) addCIDRRule(policy int, c *v2router.CIDR) {
	ipBytes := c.GetIp()
	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		log.Error("invalid cidr ip bytes len", len(ipBytes))
		return
	}
	addr = addr.Unmap()
	bits := int(c.GetPrefix())
	maxBits := 32
	if !addr.Is4() {
		maxBits = 128
	}
	if bits < 0 || bits > maxBits {
		log.Error("invalid cidr prefix", bits)
		return
	}
	r.prefixes[policy] = append(r.prefixes[policy], netip.PrefixFrom(addr, bits))
}

// matchDomain 返回命中的策略（Block/Bypass/Proxy），-1 未命中
func (r *compiledRules) matchDomain(target string) int {
	lower := strings.ToLower(target)
	for i, pd := range r.policyDomains {
		if pd.empty() {
			continue
		}
		if _, ok := pd.full[lower]; ok {
			return i
		}
		if pd.trie.lookup(lower) {
			return i
		}
		for _, kw := range pd.keyword {
			if strings.Contains(target, kw) {
				return i
			}
		}
		for _, re := range pd.regex {
			if re.MatchString(target) {
				return i
			}
		}
	}
	return -1
}

// matchIP 返回命中的策略，-1 未命中；全程 netip 无堆分配
func (r *compiledRules) matchIP(target net.IP) int {
	if target == nil {
		return -1
	}
	addr, ok := netip.AddrFromSlice(target)
	if !ok {
		return -1
	}
	addr = addr.Unmap()
	for i := 0; i < 3; i++ {
		for _, p := range r.prefixes[i] {
			// 家族不一致（v4 目标 vs v6 前缀等）直接跳过
			if p.Addr().Is4() != addr.Is4() {
				continue
			}
			if p.Contains(addr) {
				return i
			}
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// DNS 缓存：带超时、短 TTL 与防惊群（minimal singleflight）。
// ip_if_non_match / ip_on_demand 策略会对每个域名发起系统解析，无缓存时
// 高频建连会产生解析风暴。
// ---------------------------------------------------------------------------

const (
	dnsCacheTTL     = 5 * time.Minute
	dnsQueryTimeout = 5 * time.Second
)

type dnsEntry struct {
	ip      net.IP
	expires time.Time
}

type dnsCall struct {
	done chan struct{}
	ip   net.IP
	err  error
}

var (
	dnsMu    sync.Mutex
	dnsCache = make(map[string]dnsEntry)
	dnsInFly = make(map[string]*dnsCall)
)

// resolveIPWithCache 域名解析：命中未过期缓存直接返回；同域名并发请求
// 合并到同一次解析；解析限时 5s
func resolveIPWithCache(domain string) (net.IP, error) {
	now := time.Now()
	dnsMu.Lock()
	if e, ok := dnsCache[domain]; ok && now.Before(e.expires) {
		ip := e.ip
		dnsMu.Unlock()
		return ip, nil
	}
	if call, ok := dnsInFly[domain]; ok {
		dnsMu.Unlock()
		<-call.done
		return call.ip, call.err
	}
	call := &dnsCall{done: make(chan struct{})}
	dnsInFly[domain] = call
	dnsMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), dnsQueryTimeout)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
		dnsMu.Lock()
		if err == nil && len(addrs) > 0 {
			call.ip = addrs[0].IP
			dnsCache[domain] = dnsEntry{ip: call.ip, expires: time.Now().Add(dnsCacheTTL)}
		} else {
			if err == nil {
				err = common.NewError("no address resolved for " + domain)
			}
			call.err = err
		}
		delete(dnsInFly, domain)
		dnsMu.Unlock()
		close(call.done)
	}()

	<-call.done
	return call.ip, call.err
}

// newIPAddress 将域名地址解析为 IP 地址（带缓存）；IP 地址原样转换
func newIPAddress(address *tunnel.Address) (*tunnel.Address, error) {
	var ip net.IP
	var err error
	if address.AddressType == tunnel.DomainName {
		ip, err = resolveIPWithCache(address.DomainName)
		if err != nil {
			return nil, common.NewError("router failed to resolve ip").Base(err)
		}
	} else {
		ip = address.IP
	}
	if ip == nil {
		return nil, common.NewError("router failed to resolve ip: nil ip")
	}
	newAddress := &tunnel.Address{
		IP:   ip,
		Port: address.Port,
	}
	if ip.To4() != nil {
		newAddress.AddressType = tunnel.IPv4
	} else {
		newAddress.AddressType = tunnel.IPv6
	}
	return newAddress, nil
}

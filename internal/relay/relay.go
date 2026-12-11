// Package relay 把发往白名单域名的连接改道到 DoH 返回的中转节点，
// 并用 SNI + 证书签发者固定（pinning）的方式判断对端是否可信。
//
// 工作机制和本机上那个内置代理的浏览器一致：
//  1. 用学术 DoH 解析目标域名，得到一个「中转节点」IP，而不是目标站点真实 IP；
//  2. 直接和该 IP 建 TCP，再手握手 TLS，SNI 填目标域名；
//  3. 中转节点会用自签 CA 现场签发一张证书冒充目标域名，所以默认跳过系统
//     校验，改为检查签发者是否等于预期值（默认 "Scholar Verify"）。
package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"ghrelay/internal/doh"
)

// Dialer 是带 DoH 解析与证书固定能力的拨号器。
type Dialer struct {
	Resolver *doh.Resolver

	// Issuer 是必须匹配的证书签发者关键字，默认为 "Scholar Verify"。
	// 置空且 Insecure 为 true 时表示完全不校验（不推荐）。
	Issuer   string
	Insecure bool

	Timeout          time.Duration // 建连超时，默认 10s
	HandshakeTimeout time.Duration // TLS 握手超时，默认 12s

	// Static 可以手工指定 host -> 中转节点 IP，跳过 DoH。
	Static map[string]net.IP

	// Allowed 为允许代理的域名，支持 "*.example.com" 形式；为空表示不限制。
	Allowed []string

	// Logf 可选，用于输出拨号细节。
	Logf func(format string, args ...any)

	// AutoSelect 打开自动选点：先给候选节点测速，最快的先连；默认开着。
	// 关掉就按 DoH 返回顺序试。
	AutoSelect bool

	// CachePath 是选点结果缓存文件；留空用用户缓存目录，设为 "off" 不落盘。
	CachePath string

	state *selState
}

// New 返回一个带默认值的 Dialer。
func New(r *doh.Resolver) *Dialer {
	return &Dialer{
		Resolver:         r,
		Issuer:           "Scholar Verify",
		Timeout:          10 * time.Second,
		HandshakeTimeout: 12 * time.Second,
		AutoSelect:       true,
	}
}

func (d *Dialer) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

// AllowedHost 判断域名是否在白名单内。
func (d *Dialer) AllowedHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(d.Allowed) == 0 {
		return true
	}
	for _, p := range d.Allowed {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		if strings.HasPrefix(p, "*.") && strings.HasSuffix(host, p[1:]) {
			return true
		}
	}
	return false
}

// EndpointIP 返回该域名应该连的中转节点地址（列表第一个）。
func (d *Dialer) EndpointIP(ctx context.Context, host string) (net.IP, error) {
	ips, err := d.EndpointIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}

// EndpointIPs 返回候选中转节点列表，用于逐个尝试。
func (d *Dialer) EndpointIPs(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, ok := d.Static[host]; ok && ip != nil {
		return []net.IP{ip}, nil
	}
	if d.Resolver == nil {
		return nil, fmt.Errorf("没有配置 resolver，且 %s 没有静态映射", host)
	}
	ips, err := d.Resolver.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) > maxCandidates {
		ips = ips[:maxCandidates] // 最多试这么多个，避免慢节点拖太久
	}
	return ips, nil
}

// DialTLS 实现 http.Transport 的 DialTLSContext。
// addr 形如 "github.com:443"，这里会忽略它解析出的 IP，改用中转节点。
func (d *Dialer) DialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("非法地址 %q: %w", addr, err)
	}
	if !d.AllowedHost(host) {
		return nil, fmt.Errorf("域名 %s 不在白名单内", host)
	}

	ips, err := d.orderedIPs(ctx, host)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ip := range ips {
		conn, err := d.dialOneTLS(ctx, host, ip.String(), port)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		d.markFail(host, ip)
		d.logf("%s: 节点 %s 失败，换下一个: %v", host, ip, err)
	}
	return nil, fmt.Errorf("所有中转节点都连不上（%d 个）: %w", len(ips), lastErr)
}

// dialOneTLS 对单个中转节点建 TCP + TLS 并校验证书。
func (d *Dialer) dialOneTLS(ctx context.Context, host, ip, port string) (net.Conn, error) {
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	start := time.Now()
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, fmt.Errorf("连接中转 %s: %w", ip, err)
	}

	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // 中转是自签 CA，校验交给下面的 verify
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}
	conn := tls.Client(raw, cfg)

	hsTimeout := d.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 12 * time.Second
	}
	hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
	defer cancel()

	if err := conn.HandshakeContext(hsCtx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS 握手 %s: %w", host, err)
	}
	if err := d.verify(conn, host); err != nil {
		conn.Close()
		return nil, err
	}
	d.logf("%s -> %s  (%s, 握手 %s)", host, ip, conn.ConnectionState().NegotiatedProtocol, time.Since(start).Round(time.Millisecond))
	return conn, nil
}

// DialContext 处理明文 http 请求（同样改道到中转节点，逐个尝试）。
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !d.AllowedHost(host) {
		return nil, fmt.Errorf("域名 %s 不在白名单内", host)
	}
	ips, err := d.orderedIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		d.markFail(host, ip)
	}
	return nil, fmt.Errorf("所有中转节点都连不上: %w", lastErr)
}

func (d *Dialer) verify(conn *tls.Conn, host string) error {
	state := conn.ConnectionState()
	certs := state.PeerCertificates
	if len(certs) == 0 {
		return fmt.Errorf("%s: 对端没有提供证书", host)
	}
	leaf := certs[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("%s: 证书不在有效期内 (%s ~ %s)", host, leaf.NotBefore.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02"))
	}
	if d.Insecure {
		return nil
	}
	if d.Issuer == "" {
		return fmt.Errorf("%s: 未设置 -issuer 且未开启 -insecure，拒绝连接", host)
	}
	issuer := leaf.Issuer.String()
	if !strings.Contains(issuer, d.Issuer) {
		return fmt.Errorf("%s: 证书签发者不匹配，期望包含 %q，实际 %q", host, d.Issuer, issuer)
	}
	return nil
}

// Transport 返回一个走中转节点的 http.Transport。
func (d *Dialer) Transport() *http.Transport {
	tr := &http.Transport{
		DialTLSContext:        d.DialTLS,
		DialContext:           d.DialContext,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     false,
		Proxy:                 nil, // 绕过系统代理
	}
	return tr
}

// Client 返回一个可直接请求白名单域名的 http.Client。
func (d *Dialer) Client() *http.Client {
	return &http.Client{
		Transport: d.Transport(),
		Timeout:   60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("重定向次数过多")
			}
			return nil
		},
	}
}

// ProbeResult 是连通性探测结果。
type ProbeResult struct {
	Host       string
	IP         net.IP
	Latency    time.Duration
	Subject    string
	Issuer     string
	NotAfter   time.Time
	ALPN       string
	TLSVersion string
}

// Probe 走一遍完整的 DoH -> TCP -> TLS 流程，用于自检。
func (d *Dialer) Probe(ctx context.Context, host string) (*ProbeResult, error) {
	start := time.Now()
	conn, err := d.DialTLS(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var ip net.IP
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		ip = addr.IP
	}

	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("非 TLS 连接")
	}
	state := tc.ConnectionState()
	leaf, err := x509.ParseCertificate(state.PeerCertificates[0].Raw)
	if err != nil {
		return nil, err
	}
	version := map[uint16]string{
		tls.VersionTLS12: "TLS 1.2",
		tls.VersionTLS13: "TLS 1.3",
	}[state.Version]

	return &ProbeResult{
		Host:       host,
		IP:         ip,
		Latency:    time.Since(start),
		Subject:    leaf.Subject.String(),
		Issuer:     leaf.Issuer.String(),
		NotAfter:   leaf.NotAfter,
		ALPN:       state.NegotiatedProtocol,
		TLSVersion: version,
	}, nil
}

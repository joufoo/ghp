// Package doh 是最小实现的 DNS-over-HTTPS 解析器（RFC 8484 的 JSON 接口）。
//
// 它只用标准库：向形如 https://doh.example/dns-query 的地址发 GET 请求，
// 取回 JSON 形式的 A 记录。带一个进程内的 TTL 缓存，避免每次连接都去查。
package doh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Answer 是一条 DNS 应答记录。
type Answer struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

type response struct {
	Status int      `json:"Status"`
	Answer []Answer `json:"Answer"`
}

// Resolver 按顺序尝试 Endpoints，第一个成功的结果会被缓存 TTL 秒。
type Resolver struct {
	Endpoints []string
	HTTP      *http.Client

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	ips []net.IP
	exp time.Time
}

// New 构造解析器。endpoints 为空时使用学术 DoH。
func New(endpoints ...string) *Resolver {
	if len(endpoints) == 0 {
		endpoints = []string{"https://doh.scholar.edu.cn/dns-query"}
	}
	return &Resolver{
		Endpoints: endpoints,
		HTTP:      &http.Client{Timeout: 8 * time.Second},
		cache:     make(map[string]cacheEntry),
	}
}

// LookupIP 解析 host 的 A 记录。host 本身是 IP 时直接返回。
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}

	r.mu.Lock()
	if e, ok := r.cache[host]; ok && time.Now().Before(e.exp) {
		ips := e.ips
		r.mu.Unlock()
		return ips, nil
	}
	r.mu.Unlock()

	var errs []string
	for _, ep := range r.Endpoints {
		ips, ttl, err := r.query(ctx, ep, host)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", ep, err))
			continue
		}
		if len(ips) == 0 {
			errs = append(errs, ep+": 应答为空")
			continue
		}
		if ttl < 30 {
			ttl = 30
		}
		r.mu.Lock()
		r.cache[host] = cacheEntry{ips: ips, exp: time.Now().Add(time.Duration(ttl) * time.Second)}
		r.mu.Unlock()
		return ips, nil
	}
	return nil, fmt.Errorf("doh 解析 %s 失败: %s", host, strings.Join(errs, "; "))
}

// LookupFirst 返回第一个可用地址。
func (r *Resolver) LookupFirst(ctx context.Context, host string) (net.IP, error) {
	ips, err := r.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}

func (r *Resolver) query(ctx context.Context, endpoint, host string) ([]net.IP, int, error) {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	u := endpoint + sep + "name=" + url.QueryEscape(host) + "&type=A"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := r.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}

	var out response
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, 0, fmt.Errorf("解析 JSON: %w", err)
	}
	if out.Status != 0 {
		return nil, 0, fmt.Errorf("DNS rcode %d", out.Status)
	}

	var ips []net.IP
	ttl := 3600
	for _, a := range out.Answer {
		if a.Type != 1 { // 只要 A 记录
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(a.Data)); ip != nil {
			ips = append(ips, ip)
			if a.TTL > 0 && a.TTL < ttl {
				ttl = a.TTL
			}
		}
	}
	return ips, ttl, nil
}

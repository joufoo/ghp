package relay

// 自动选点：同一域名往往解析出好几个中转节点，冷热缓存差别极大。
// 这里在每个域名首次连接前，对候选节点并发做一次小样本测速（64 KB Range 请求），
// 把最快的排前面；结果缓存 10 分钟（并落盘，跨进程复用）。
// 某个节点连不上会被临时降级，避免每次都撞上去。

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	rankTTL       = 10 * time.Minute
	failBackoff   = 10 * time.Minute
	probeBytes    = 64 << 10
	testBytes     = 1 << 20 // doctor 里每个节点拉 1MB 样本，测真实速度
	speedTimeout  = 15 * time.Second
	probeTimeout  = 6 * time.Second
	maxCandidates = 4
)

type rankEntry struct {
	IPs   []string  `json:"ips"`
	Score []int64   `json:"score_us"` // 每个 IP 的耗时（微秒），仅用于展示
	At    time.Time `json:"at"`
}

type selState struct {
	mu     sync.Mutex
	ranks  map[string]rankEntry
	failed map[string]time.Time
	loaded bool
	saved  time.Time
}

// probePath 返回用于测速的路径；空串表示这个域名不做吞吐探测，只比握手。
// 选一个稳定 >64KB 的公开文件，否则 64KB 采样会被文件本身大小截断。
func probePath(host string) string {
	switch host {
	case "raw.githubusercontent.com":
		return "/torvalds/linux/master/MAINTAINERS"
	case "github.com", "gist.github.com":
		return "/"
	}
	return ""
}

func (d *Dialer) sel() *selState {
	if d.state == nil {
		d.state = &selState{}
	}
	return d.state
}

func (d *Dialer) cachePath() string {
	if d.CachePath != "" {
		return d.CachePath
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "ghp", "nodes.json")
}

func (d *Dialer) loadCache() {
	s := d.sel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return
	}
	s.loaded = true
	s.ranks = map[string]rankEntry{}
	s.failed = map[string]time.Time{}
	path := d.cachePath()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(raw, &s.ranks)
}

func (d *Dialer) saveCacheLocked() {
	if d.CachePath == "off" || time.Since(d.sel().saved) < 10*time.Second {
		return
	}
	path := d.cachePath()
	if path == "" {
		return
	}
	raw, err := json.MarshalIndent(d.sel().ranks, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if os.WriteFile(path, raw, 0o644) == nil {
		d.sel().saved = time.Now()
	}
}

func failKey(host string, ip net.IP) string { return host + "|" + ip.String() }

// markFail 记录节点失败，短时间内把它排到最后。
func (d *Dialer) markFail(host string, ip net.IP) {
	if ip == nil {
		return
	}
	s := d.sel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.failed = map[string]time.Time{}
	}
	s.failed[failKey(host, ip)] = time.Now()
}

func (d *Dialer) recentlyFailed(host string, ip net.IP) bool {
	s := d.sel()
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.failed[failKey(host, ip)]
	return ok && time.Since(t) < failBackoff
}

// orderedIPs 返回按「预期最快」排序的候选节点。
func (d *Dialer) orderedIPs(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := d.EndpointIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	if !d.AutoSelect || len(ips) < 2 {
		return ips, nil
	}
	return d.rank(ctx, host, ips), nil
}

// rank 返回测速后的顺序；命中缓存就直接用。
func (d *Dialer) rank(ctx context.Context, host string, cands []net.IP) []net.IP {
	d.loadCache()
	s := d.sel()

	s.mu.Lock()
	entry, ok := s.ranks[host]
	s.mu.Unlock()

	order := map[string]int{}
	if ok && time.Since(entry.At) < rankTTL {
		for i, ipStr := range entry.IPs {
			order[ipStr] = i
		}
	}

	fresh := ok && time.Since(entry.At) < rankTTL
	if !fresh {
		order = d.measure(ctx, host, cands)
	}

	out := append([]net.IP(nil), cands...)
	sort.SliceStable(out, func(i, j int) bool {
		oi, iok := order[out[i].String()]
		oj, jok := order[out[j].String()]
		if iok != jok {
			return iok
		}
		if iok && jok {
			return oi < oj
		}
		return false
	})
	// 最近失败的节点挪到最后，但仍保留为兜底
	sort.SliceStable(out, func(i, j int) bool {
		return !d.recentlyFailed(host, out[i]) && d.recentlyFailed(host, out[j])
	})
	return out
}

// measure 并发测速，返回 ip -> 名次。
func (d *Dialer) measure(ctx context.Context, host string, cands []net.IP) map[string]int {
	type res struct {
		ip    net.IP
		score time.Duration
		err   error
	}
	ch := make(chan res, len(cands))
	for _, ip := range cands {
		go func(ip net.IP) {
			score, err := d.scoreNode(ctx, host, ip)
			ch <- res{ip, score, err}
		}(ip)
	}

	var got []res
	for range cands {
		got = append(got, <-ch)
	}
	sort.Slice(got, func(i, j int) bool {
		ei, ej := got[i].err != nil, got[j].err != nil
		if ei != ej {
			return !ei
		}
		return got[i].score < got[j].score
	})

	order := map[string]int{}
	entry := rankEntry{At: time.Now()}
	for i, r := range got {
		if r.err != nil {
			d.logf("%s: 节点 %s 测速失败: %v", host, r.ip, r.err)
			continue
		}
		order[r.ip.String()] = i
		entry.IPs = append(entry.IPs, r.ip.String())
		entry.Score = append(entry.Score, r.score.Microseconds())
		d.logf("%s: 节点 %s 得分 %s", host, r.ip, r.score.Round(time.Millisecond))
	}

	s := d.sel()
	s.mu.Lock()
	if s.ranks == nil {
		s.ranks = map[string]rankEntry{}
	}
	if len(entry.IPs) > 0 {
		s.ranks[host] = entry
	}
	d.saveCacheLocked()
	s.mu.Unlock()
	return order
}

// scoreNode 用一次带 Range 的 GET 估算该节点的真实可用速度；
// 域名没有合适的小文件就退化为握手耗时。
func (d *Dialer) scoreNode(ctx context.Context, host string, ip net.IP) (time.Duration, error) {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	start := time.Now()
	conn, err := d.dialOneTLS(pctx, host, ip.String(), "443")
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	hs := time.Since(start)

	path := probePath(host)
	if path == "" {
		return hs, nil
	}

	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-%d\r\nUser-Agent: ghp-probe\r\nConnection: close\r\n\r\n",
		path, host, probeBytes-1)
	if _, err := io.WriteString(conn, req); err != nil {
		return hs, nil
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return hs, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return hs, nil
	}
	n, _ := io.CopyN(io.Discard, br, probeBytes)
	elapsed := time.Since(start)
	if n < 8<<10 {
		return hs, nil // 样本太小不采信
	}
	// 扣掉握手时间后按拿到 n 字节的耗时折算成 64KB，便于和别的节点比
	body := elapsed - hs
	return hs + time.Duration(float64(body)*float64(probeBytes)/float64(n)), nil
}

// NodeSpeed 探测某个域名的所有候选节点，返回 (ip, 速度 KB/s, 错误)，供 doctor 展示。
func (d *Dialer) NodeSpeed(ctx context.Context, host string) []NodeResult {
	ips, err := d.EndpointIPs(ctx, host)
	if err != nil {
		return []NodeResult{{Host: host, Err: err}}
	}
	out := make([]NodeResult, 0, len(ips))
	for _, ip := range ips {
		start := time.Now()
		_, err := d.dialOneTLS(ctx, host, ip.String(), "443")
		hs := time.Since(start)
		if err != nil {
			out = append(out, NodeResult{Host: host, IP: ip, Err: err})
			continue
		}
		nr := NodeResult{Host: host, IP: ip, Handshake: hs}
		path := probePath(host)
		if path != "" {
			t0 := time.Now()
			n, _ := d.throughput(ctx, host, ip, path, testBytes, speedTimeout)
			el := time.Since(t0)
			if n > 0 && el > 0 {
				nr.Bytes = n
				nr.Elapsed = el
				nr.KBps = float64(n) / 1024 / el.Seconds()
			}
		}
		out = append(out, nr)
	}
	return out
}

// NodeResult 是单个节点的探测结果。
type NodeResult struct {
	Host      string
	IP        net.IP
	Handshake time.Duration
	Bytes     int64
	Elapsed   time.Duration
	KBps      float64
	Err       error
}

func (d *Dialer) throughput(ctx context.Context, host string, ip net.IP, path string, limit int64, timeout time.Duration) (int64, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.dialOneTLS(pctx, host, ip.String(), "443")
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-%d\r\nUser-Agent: ghp-probe\r\nConnection: close\r\n\r\n",
		path, host, limit-1)
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	n, _ := io.CopyN(io.Discard, br, limit)
	return n, nil
}

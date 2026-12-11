// Package proxy 提供一个本地反向代理：把 http://127.0.0.1:PORT/{host}/{path}
// 转发到 https://{host}/{path}，而真正的出口由 relay.Dialer 决定。
//
// 之所以做成反向代理而不是 CONNECT 隧道：中转节点会用自己的证书冒充目标站点，
// 普通客户端（curl、git、浏览器）不会信任它。放在本地明文 http 上，
// 客户端不需要装任何证书就能用。
//
// raw.githubusercontent.com 还可以走 CDN 镜像（默认 jsDelivr）加速：镜像有正规
// 证书、不需要中转解密，通常比中转更快；镜像失败（404/5xx/超时）自动回退中转。
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"ghrelay/internal/relay"
)

// Server 是本地反向代理。
type Server struct {
	Addr string // 监听地址，如 127.0.0.1:8899

	Dialer    *relay.Dialer
	Transport http.RoundTripper

	// CDNBase 是 raw.githubusercontent.com 的镜像前缀，例如
	// https://cdn.jsdelivr.net/gh。留空表示不走镜像。
	CDNBase string
	// MirrorClient 用于访问镜像（默认走系统 DNS + 正常证书校验）。
	MirrorClient *http.Client
	// HedgeDelay 是「镜像先跑、超时就让中转同时上」的等待时长。
	// 0 表示用默认 800ms；负数表示不竞速，镜像失败才回退。
	HedgeDelay time.Duration

	// RewriteRedirects 把白名单内域名的 3xx Location 改写回本地地址。
	RewriteRedirects bool
	// StripCookieDomain 去掉 Set-Cookie 上的 Domain，避免 127.0.0.1 被拒收。
	StripCookieDomain bool

	Logger *log.Logger
}

// New 构造一个带默认值的 Server。
func New(addr string, d *relay.Dialer) *Server {
	return &Server{
		Addr:              addr,
		Dialer:            d,
		Transport:         d.Transport(),
		CDNBase:           "https://cdn.jsdelivr.net/gh",
		MirrorClient:      &http.Client{Timeout: 8 * time.Second},
		RewriteRedirects:  true,
		StripCookieDomain: true,
		Logger:            log.Default(),
	}
}

// Serve 在已有监听器上提供服务，直到 ctx 结束。用于 127.0.0.1:0 这种临时端口。
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.Transport == nil {
		s.Transport = s.Dialer.Transport()
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 20 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ListenAndServe 启动服务，直到 ctx 结束。
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

var hopHeaders = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		target, err := s.targetURL(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			s.logf("%s %s -> 400 %v", r.Method, r.URL.RequestURI(), err)
			return
		}
		if s.Dialer != nil && !s.Dialer.AllowedHost(target.Hostname()) {
			http.Error(w, "域名不在白名单: "+target.Hostname(), http.StatusForbidden)
			s.logf("%s %s -> 403 白名单外", r.Method, target.String())
			return
		}

		var resp *http.Response
		via := "relay"

		if s.CDNBase != "" && s.mirrorable(r, target) {
			var err error
			resp, via, err = s.hedgedGet(r, target)
			if err != nil {
				s.logf("镜像与中转都失败: %v", err)
			}
		}

		// 一条路被限流/出错（中转出口 IP 是共享的，常见 429），换另一条再试一次
		if resp != nil && retryableStatus(resp.StatusCode) {
			if via == "relay" && s.CDNBase != "" && s.mirrorable(r, target) {
				if mresp, err := s.doMirror(r.Context(), r, target); err == nil {
					resp.Body.Close()
					resp, via = mresp, "cdn"
				}
			} else if via == "cdn" {
				if rresp, err := s.roundTripRelay(r, target); err == nil {
					resp.Body.Close()
					resp, via = rresp, "relay"
				}
			}
		}

		if resp == nil {
			var err error
			resp, err = s.roundTripRelay(r, target)
			if err != nil {
				http.Error(w, "上游请求失败: "+err.Error(), http.StatusBadGateway)
				s.logf("%s %s -> 502 %v", r.Method, target.String(), err)
				return
			}
			via = "relay"
		}

		s.writeResponse(w, r, target, resp, via, start)
	})
}

// retryableStatus 表示这条线路这次没成，值得换另一条线路再试。
func retryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// roundTripRelay 把请求经中转节点发出。
func (s *Server) roundTripRelay(r *http.Request, target *url.URL) (*http.Response, error) {
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		return nil, err
	}
	copyHeaders(outReq.Header, r.Header)
	outReq.Host = target.Hostname()
	outReq.ContentLength = r.ContentLength
	return s.Transport.RoundTrip(outReq)
}

// hedgedGet 让镜像和中转赛跑：镜像先出发，HedgeDelay 内没拿到响应就把中转也拉起来，
// 谁先给出可用响应就用谁，另一个直接取消。这样不管哪边当天快，都不用人工选。
func (s *Server) hedgedGet(r *http.Request, target *url.URL) (*http.Response, string, error) {
	delay := s.HedgeDelay
	if delay == 0 {
		delay = 800 * time.Millisecond
	}

	parent := r.Context()
	mctx, mcancel := context.WithCancel(parent)
	rctx, rcancel := context.WithCancel(parent)

	// 赢家的 context 必须活到响应体读完，所以只取消输掉的那一路
	keepMirror, keepRelay := false, false
	defer func() {
		if !keepMirror {
			mcancel()
		}
		if !keepRelay {
			rcancel()
		}
	}()

	type result struct {
		resp *http.Response
		via  string
		err  error
	}
	ch := make(chan result, 2)

	go func() {
		resp, err := s.doMirror(mctx, r, target)
		select {
		case ch <- result{resp, "cdn", err}:
		case <-mctx.Done():
			if resp != nil {
				resp.Body.Close()
			}
		}
	}()

	relayStarted := false
	startRelay := func() {
		if relayStarted {
			return
		}
		relayStarted = true
		go func() {
			resp, err := s.roundTripRelay(withCtx(r, rctx), target)
			select {
			case ch <- result{resp, "relay", err}:
			case <-rctx.Done():
				if resp != nil {
					resp.Body.Close()
				}
			}
		}()
	}

	if delay < 0 {
		// 不竞速：等镜像结果，失败再上中转
		select {
		case res := <-ch:
			if res.err == nil {
				keepMirror = true
				return res.resp, res.via, nil
			}
			startRelay()
			res2 := <-ch
			if res2.err == nil {
				keepRelay = true
				return res2.resp, res2.via, nil
			}
			return nil, "", res2.err
		case <-parent.Done():
			return nil, "", parent.Err()
		}
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	timerC := timer.C

	mirrorDone, relayDone := false, false
	var lastErr error
	for {
		if mirrorDone && relayDone {
			if lastErr == nil {
				lastErr = fmt.Errorf("镜像与中转都失败")
			}
			return nil, "", lastErr
		}
		select {
		case res := <-ch:
			if res.via == "cdn" {
				mirrorDone = true
			} else {
				relayDone = true
			}
			if res.err == nil {
				if res.via == "cdn" {
					keepMirror = true
				} else {
					keepRelay = true
				}
				return res.resp, res.via, nil
			}
			lastErr = res.err
			if res.via == "cdn" {
				startRelay() // 镜像失败，立刻让中转顶上
			}
		case <-timerC:
			timerC = nil
			startRelay()
		case <-parent.Done():
			return nil, "", parent.Err()
		}
	}
}

// withCtx 复制一个请求，只替换 context，其余字段共享（body 只被一个分支读取）。
func withCtx(r *http.Request, ctx context.Context) *http.Request {
	c := r.Clone(ctx)
	c.Body = r.Body
	return c
}

func (s *Server) writeResponse(w http.ResponseWriter, r *http.Request, target *url.URL, resp *http.Response, via string, start time.Time) {
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	w.Header().Set("X-Ghp-Source", via)

	if s.RewriteRedirects {
		if loc := w.Header().Get("Location"); loc != "" {
			w.Header().Set("Location", s.rewriteLocation(loc, target.Hostname(), r))
		}
	}
	if s.StripCookieDomain {
		if sc := w.Header().Values("Set-Cookie"); len(sc) > 0 {
			w.Header().Del("Set-Cookie")
			for _, c := range sc {
				w.Header().Add("Set-Cookie", stripDomain(c))
			}
		}
	}

	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			_ = rc.Flush()
		}
		if readErr != nil {
			break
		}
	}
	s.logf("%s %s -> %d %dB [%s] %s", r.Method, target.String(), resp.StatusCode, resp.ContentLength, via, time.Since(start).Round(time.Millisecond))
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

// mirrorable 只对 raw 的普通 GET/HEAD 生效（带 Range 的请求交给中转，保证语义）。
func (s *Server) mirrorable(r *http.Request, target *url.URL) bool {
	if target.Hostname() != "raw.githubusercontent.com" {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get("Range") != "" {
		return false
	}
	_, ok := s.mirrorURL(target)
	return ok
}

// MirrorURL 把
//
//	https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path...}
//
// 映射成
//
//	{base}/{owner}/{repo}@{ref}/{path...}
//
// base 形如 https://cdn.jsdelivr.net/gh。非 raw 地址返回 false。
func MirrorURL(base, rawURL string) (string, bool) {
	if base == "" {
		return "", false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() != "raw.githubusercontent.com" {
		return "", false
	}
	segs := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if len(segs) < 4 {
		return "", false
	}
	for _, seg := range segs[:3] {
		if seg == "" {
			return "", false
		}
	}
	owner, repo, ref := segs[0], segs[1], segs[2]
	rest := strings.Join(segs[3:], "/")
	out := strings.TrimSuffix(base, "/") + "/" + owner + "/" + repo + "@" + ref + "/" + rest
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out, true
}

func (s *Server) mirrorURL(target *url.URL) (string, bool) {
	return MirrorURL(s.CDNBase, target.String())
}

func (s *Server) doMirror(ctx context.Context, r *http.Request, target *url.URL) (*http.Response, error) {
	mirror, ok := s.mirrorURL(target)
	if !ok {
		return nil, fmt.Errorf("无法映射到镜像")
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, mirror, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", r.Header.Get("User-Agent"))

	client := s.MirrorClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		return nil, fmt.Errorf("镜像返回 %s", resp.Status)
	}
	return resp, nil
}

// targetURL 支持两种写法：
//
//	/github.com/user/repo?x=1      （host 形式，推荐）
//	/https://github.com/user/repo  （整 URL 形式）
func (s *Server) targetURL(r *http.Request) (*url.URL, error) {
	p := r.URL.EscapedPath()
	if p == "" {
		p = "/"
	}

	var full string
	if strings.HasPrefix(p, "/https://") || strings.HasPrefix(p, "/http://") {
		full = strings.TrimPrefix(p, "/")
		if r.URL.RawQuery != "" {
			full += "?" + r.URL.RawQuery
		}
	} else {
		rest := strings.TrimPrefix(p, "/")
		host, tail, ok := strings.Cut(rest, "/")
		if !ok || host == "" {
			return nil, fmt.Errorf("路径应为 /<host>/<path>，例如 /github.com/octocat/Hello-World")
		}
		full = "https://" + host + "/" + tail
		if r.URL.RawQuery != "" {
			full += "?" + r.URL.RawQuery
		}
	}

	u, err := url.Parse(full)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("只支持 http/https，收到 %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("缺少目标域名")
	}
	return u, nil
}

// rewriteLocation 把白名单内的绝对地址改写成本地路径，例如
// https://github.com/x -> http://127.0.0.1:8899/github.com/x
// https://release-assets.githubusercontent.com/y -> http://127.0.0.1:8899/release-assets.githubusercontent.com/y
func (s *Server) rewriteLocation(loc, targetHost string, r *http.Request) string {
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" {
		return loc
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return loc
	}
	host := u.Hostname()
	if host != targetHost && (s.Dialer == nil || !s.Dialer.AllowedHost(host)) {
		return loc
	}
	out := "http://" + r.Host + "/" + host + u.EscapedPath()
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if hopHeaders[strings.ToLower(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

var domainAttr = regexp.MustCompile(`(?i);\s*domain=[^;]*`)

func stripDomain(cookie string) string {
	return domainAttr.ReplaceAllString(cookie, "")
}

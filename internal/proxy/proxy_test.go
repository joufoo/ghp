package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ghrelay/internal/relay"
)

type fakeTransport struct {
	gotURL  string
	gotHost string
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.gotURL = r.URL.String()
	f.gotHost = r.Host
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	h.Set("Set-Cookie", "a=1; Path=/; Domain=.github.com; Secure")
	return &http.Response{
		StatusCode: 200,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader("<html>ok</html>")),
	}, nil
}

func newTestServer() (*Server, *fakeTransport) {
	d := relay.New(nil)
	d.Allowed = []string{"github.com"}
	ft := &fakeTransport{}
	s := &Server{Dialer: d, Transport: ft, RewriteRedirects: true, StripCookieDomain: true}
	return s, ft
}

func TestHostPathMapping(t *testing.T) {
	s, ft := newTestServer()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/github.com/octocat/Hello-World?a=1", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("状态码 = %d", rec.Code)
	}
	if ft.gotURL != "https://github.com/octocat/Hello-World?a=1" {
		t.Fatalf("上游 URL = %q", ft.gotURL)
	}
	if ft.gotHost != "github.com" {
		t.Fatalf("Host 头 = %q", ft.gotHost)
	}
	if body := rec.Body.String(); body != "<html>ok</html>" {
		t.Fatalf("body = %q", body)
	}
	if c := rec.Header().Get("Set-Cookie"); strings.Contains(strings.ToLower(c), "domain=") {
		t.Fatalf("Domain 没被去掉: %q", c)
	}
}

func TestFullURLMapping(t *testing.T) {
	s, ft := newTestServer()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/https://github.com/octocat", nil)
	s.Handler().ServeHTTP(rec, req)

	if ft.gotURL != "https://github.com/octocat" {
		t.Fatalf("上游 URL = %q", ft.gotURL)
	}
}

func TestAllowList(t *testing.T) {
	s, _ := newTestServer()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/example.com/", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态码 = %d，应为 403", rec.Code)
	}
}

func TestBadPath(t *testing.T) {
	s, _ := newTestServer()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d，应为 400", rec.Code)
	}
}

func TestRewriteLocation(t *testing.T) {
	s, _ := newTestServer()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/github.com/octocat", nil)

	got := s.rewriteLocation("https://github.com/octocat/Hello-World", "github.com", req)
	want := "http://127.0.0.1:8899/github.com/octocat/Hello-World"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if got := s.rewriteLocation("https://gist.github.com/x", "github.com", req); got != "https://gist.github.com/x" {
		t.Fatalf("不该改写的被改了: %q", got)
	}
}

// release 资源会 302 到另一个域名，这个跨域跳转必须也改写到本地，
// 否则客户端会绕过代理直连（或者直接失败）。
func TestRewriteLocationCrossHost(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"github.com", "release-assets.githubusercontent.com"}
	s := &Server{Dialer: d, Transport: &fakeTransport{}, RewriteRedirects: true}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/github.com/o/r/releases/download/v1/a.zip", nil)

	in := "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r&sig=x"
	want := "http://127.0.0.1:8899/release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r&sig=x"
	if got := s.rewriteLocation(in, "github.com", req); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	in = "https://evil.example.com/x"
	if got := s.rewriteLocation(in, "github.com", req); got != in {
		t.Fatalf("白名单外不该改写: %q", got)
	}
}

func TestMirrorURL(t *testing.T) {
	base := "https://cdn.jsdelivr.net/gh"

	got, ok := MirrorURL(base, "https://raw.githubusercontent.com/torvalds/linux/master/MAINTAINERS")
	if !ok || got != "https://cdn.jsdelivr.net/gh/torvalds/linux@master/MAINTAINERS" {
		t.Fatalf("got %q ok=%v", got, ok)
	}

	got, ok = MirrorURL(base, "https://raw.githubusercontent.com/o/r/v1.0.0/dir/a.txt?x=1")
	if !ok || got != "https://cdn.jsdelivr.net/gh/o/r@v1.0.0/dir/a.txt?x=1" {
		t.Fatalf("got %q ok=%v", got, ok)
	}

	if _, ok := MirrorURL(base, "https://github.com/o/r/raw/master/x"); ok {
		t.Fatal("非 raw 域名不该映射")
	}
	if _, ok := MirrorURL(base, "https://raw.githubusercontent.com/o/r"); ok {
		t.Fatal("路径不足 4 段不该映射")
	}
	if _, ok := MirrorURL("", "https://raw.githubusercontent.com/o/r/master/x"); ok {
		t.Fatal("base 为空时不该映射")
	}
}

type statusTransport struct {
	code int
	body string
	hit  *int
}

func (s *statusTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if s.hit != nil {
		*s.hit++
	}
	h := http.Header{}
	h.Set("Content-Type", "text/plain")
	return &http.Response{StatusCode: s.code, Header: h, Body: io.NopCloser(strings.NewReader(s.body))}, nil
}

func TestHandlerPrefersMirror(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	relayHit := 0
	s := &Server{
		Dialer:       d,
		Transport:    &statusTransport{code: 500, body: "relay", hit: &relayHit},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &statusTransport{code: 200, body: "from-cdn"}},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 || rec.Body.String() != "from-cdn" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Ghp-Source"); got != "cdn" {
		t.Fatalf("X-Ghp-Source = %q", got)
	}
	if relayHit != 0 {
		t.Fatalf("不该走中转，实际请求了 %d 次", relayHit)
	}
}

type delayTransport struct {
	delay time.Duration
	inner http.RoundTripper
}

func (d *delayTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case <-time.After(d.delay):
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	return d.inner.RoundTrip(r)
}

// 镜像迟迟不响应时，中转应该被提前拉起来并胜出。
func TestHedgeRelayWinsWhenMirrorSlow(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	relayHit := 0
	s := &Server{
		Dialer:       d,
		Transport:    &statusTransport{code: 200, body: "from-relay", hit: &relayHit},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &delayTransport{delay: 2 * time.Second, inner: &statusTransport{code: 200, body: "from-cdn"}}},
		HedgeDelay:   50 * time.Millisecond,
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)

	start := time.Now()
	s.Handler().ServeHTTP(rec, req)
	el := time.Since(start)

	if rec.Code != 200 || rec.Body.String() != "from-relay" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Ghp-Source"); got != "relay" {
		t.Fatalf("X-Ghp-Source = %q", got)
	}
	if el > time.Second {
		t.Fatalf("没有竞速，耗时 %s", el)
	}
	if relayHit != 1 {
		t.Fatalf("中转应被请求 1 次，实际 %d", relayHit)
	}
}

// 镜像够快时不该被中转抢走。
func TestHedgeMirrorWins(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	relayHit := 0
	s := &Server{
		Dialer:       d,
		Transport:    &delayTransport{delay: 2 * time.Second, inner: &statusTransport{code: 200, body: "from-relay", hit: &relayHit}},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &statusTransport{code: 200, body: "from-cdn"}},
		HedgeDelay:   50 * time.Millisecond,
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Body.String() != "from-cdn" || rec.Header().Get("X-Ghp-Source") != "cdn" {
		t.Fatalf("body=%q source=%q", rec.Body.String(), rec.Header().Get("X-Ghp-Source"))
	}
}

// HedgeDelay 为负表示不竞速：镜像成功就不要碰中转。
func TestNoHedgeWhenDisabled(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	relayHit := 0
	s := &Server{
		Dialer:       d,
		Transport:    &statusTransport{code: 200, body: "from-relay", hit: &relayHit},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &statusTransport{code: 200, body: "from-cdn"}},
		HedgeDelay:   -1,
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Body.String() != "from-cdn" {
		t.Fatalf("body=%q", rec.Body.String())
	}
	if relayHit != 0 {
		t.Fatalf("不该走中转，实际 %d 次", relayHit)
	}
}

// 中转出口共享，容易被 GitHub 限流成 429；这时应该自动去镜像拿。
func TestHandlerRelay429FallsBackToMirror(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	s := &Server{
		Dialer:       d,
		Transport:    &statusTransport{code: 429, body: "rate-limited"},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &delayTransport{delay: 300 * time.Millisecond, inner: &statusTransport{code: 200, body: "from-cdn"}}},
		HedgeDelay:   50 * time.Millisecond,
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 || rec.Body.String() != "from-cdn" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Ghp-Source"); got != "cdn" {
		t.Fatalf("X-Ghp-Source = %q", got)
	}
}

// 反向也一样：镜像 429 时改走中转。
func TestHandlerCdn429FallsBackToRelay(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	s := &Server{
		Dialer:       d,
		Transport:    &statusTransport{code: 200, body: "from-relay"},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &statusTransport{code: 429, body: "nope"}},
		HedgeDelay:   -1,
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 || rec.Body.String() != "from-relay" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Ghp-Source"); got != "relay" {
		t.Fatalf("X-Ghp-Source = %q", got)
	}
}

func TestHandlerMirrorFallback(t *testing.T) {
	d := relay.New(nil)
	d.Allowed = []string{"raw.githubusercontent.com"}
	s := &Server{
		Dialer:       d,
		Transport:    &statusTransport{code: 200, body: "from-relay"},
		CDNBase:      "https://cdn.jsdelivr.net/gh",
		MirrorClient: &http.Client{Transport: &statusTransport{code: 404, body: "nope"}},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8899/raw.githubusercontent.com/o/r/master/a.txt", nil)
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 || rec.Body.String() != "from-relay" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Ghp-Source"); got != "relay" {
		t.Fatalf("X-Ghp-Source = %q", got)
	}
}

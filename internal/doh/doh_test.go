package doh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLookupIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("name"); got != "github.com" {
			t.Errorf("name = %q", got)
		}
		if got := r.URL.Query().Get("type"); got != "A" {
			t.Errorf("type = %q", got)
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[
			{"name":"github.com.","type":5,"TTL":60,"data":"github.com.cdn.example."},
			{"name":"github.com.","type":1,"TTL":120,"data":"205.164.50.203"},
			{"name":"github.com.","type":1,"TTL":120,"data":"205.164.50.204"}
		]}`))
	}))
	defer srv.Close()

	r := New(srv.URL + "/dns-query")
	r.HTTP = srv.Client()

	ips, err := r.LookupIP(context.Background(), "GitHub.com.")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 {
		t.Fatalf("要 2 个 A 记录，实际 %d: %v", len(ips), ips)
	}
	if ips[0].String() != "205.164.50.203" || ips[1].String() != "205.164.50.204" {
		t.Fatalf("结果不对: %v", ips)
	}
	if e, ok := r.cache["github.com"]; !ok || time.Until(e.exp) < time.Minute {
		t.Fatalf("缓存没写对: %+v", r.cache)
	}
}

func TestLookupFallback(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()

	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"x.","type":1,"TTL":60,"data":"1.2.3.4"}]}`))
	}))
	defer good.Close()

	r := New(bad.URL+"/dns-query", good.URL+"/dns-query")
	r.HTTP = good.Client()

	ip, err := r.LookupFirst(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "1.2.3.4" {
		t.Fatalf("ip = %v", ip)
	}
}

func TestLookupNXDomain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":3}`))
	}))
	defer srv.Close()

	r := New(srv.URL + "/dns-query")
	r.HTTP = srv.Client()

	if _, err := r.LookupIP(context.Background(), "nope.invalid"); err == nil {
		t.Fatal("NXDOMAIN 应该报错")
	}
}

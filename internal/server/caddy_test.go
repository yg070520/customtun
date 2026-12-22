package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCaddyMutationsAreSerialized(t *testing.T) {
	var inFlight int32
	var maxInFlight int32
	var requests int32

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			prev := atomic.LoadInt32(&maxInFlight)
			if cur <= prev || atomic.CompareAndSwapInt32(&maxInFlight, prev, cur) {
				break
			}
		}
		atomic.AddInt32(&requests, 1)
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := &Server{caddyAdminURL: ts.URL}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.registerCaddyRoute("test", "test.jatus.top", "127.0.0.1:12345", "http"); err != nil {
				t.Errorf("registerCaddyRoute: %v", err)
			}
			if err := s.removeCaddyRoute("test"); err != nil {
				t.Errorf("removeCaddyRoute: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt32(&requests); got != 16 {
		t.Fatalf("expected 16 admin requests, got %d", got)
	}
	if got := atomic.LoadInt32(&maxInFlight); got != 1 {
		t.Fatalf("caddy admin requests overlapped: max in-flight = %d", got)
	}
}

func TestRemoveCaddyRouteNotFoundIsSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/id/tunnel-") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"unknown object ID 'tunnel-missing'"}`))
	}))
	defer ts.Close()

	s := &Server{caddyAdminURL: ts.URL}
	if err := s.removeCaddyRoute("missing"); err != nil {
		t.Fatalf("expected 404 to be treated as success, got %v", err)
	}
}

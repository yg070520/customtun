package server

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type trackingCloser struct {
	once   sync.Once
	closed chan struct{}
}

func newTrackingCloser() *trackingCloser {
	return &trackingCloser{closed: make(chan struct{})}
}

func (c *trackingCloser) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *trackingCloser) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func TestCaddyReconcilerDisconnectsMissingRoute(t *testing.T) {
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("reconciler must not mutate Caddy, got %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode([]caddyRoute{})
	}))
	defer ts.Close()

	closer := newTrackingCloser()
	s := &Server{
		caddyAdminURL: ts.URL,
		activeRoutes: map[string]caddyRouteSpec{
			"app": {
				Subdomain:   "app",
				Domain:      "app.jatus.top",
				BackendAddr: "127.0.0.1:18000",
				Scheme:      "http",
				Conn:        closer,
			},
		},
	}

	s.reconcileCaddyRoutes()

	if !closer.isClosed() {
		t.Fatal("expected missing route to disconnect the SSH client")
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("expected one route read, got %d requests", got)
	}
}

func TestCaddyReconcilerKeepsHealthyRoute(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]caddyRoute{{
			ID:    "tunnel-app",
			Match: []caddyMatch{{Host: []string{"app.jatus.top"}}},
			Handle: []caddyHandle{{
				Handler:   "reverse_proxy",
				Upstreams: []caddyUpstream{{Dial: "127.0.0.1:18000"}},
			}},
		}})
	}))
	defer ts.Close()

	closer := newTrackingCloser()
	s := &Server{
		caddyAdminURL: ts.URL,
		activeRoutes: map[string]caddyRouteSpec{
			"app": {
				Subdomain:   "app",
				Domain:      "app.jatus.top",
				BackendAddr: "127.0.0.1:18000",
				Scheme:      "http",
				Conn:        closer,
			},
		},
	}

	s.reconcileCaddyRoutes()

	if closer.isClosed() {
		t.Fatal("expected matching route to keep the SSH client connected")
	}
}

func TestCaddyReconcilerDisconnectsStaleRoute(t *testing.T) {
	tests := []struct {
		name   string
		handle caddyHandle
	}{
		{
			name: "wrong backend",
			handle: caddyHandle{
				Handler:   "reverse_proxy",
				Upstreams: []caddyUpstream{{Dial: "127.0.0.1:19999"}},
			},
		},
		{
			name: "wrong TLS mode",
			handle: caddyHandle{
				Handler:   "reverse_proxy",
				Upstreams: []caddyUpstream{{Dial: "127.0.0.1:18000"}},
				Transport: &caddyTransport{
					Protocol: "http",
					TLS:      &caddyTLS{InsecureSkipVerify: true},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode([]caddyRoute{{
					ID:     "tunnel-app",
					Match:  []caddyMatch{{Host: []string{"app.jatus.top"}}},
					Handle: []caddyHandle{tt.handle},
				}})
			}))
			defer ts.Close()

			closer := newTrackingCloser()
			s := &Server{
				caddyAdminURL: ts.URL,
				activeRoutes: map[string]caddyRouteSpec{
					"app": {
						Subdomain:   "app",
						Domain:      "app.jatus.top",
						BackendAddr: "127.0.0.1:18000",
						Scheme:      "http",
						Conn:        closer,
					},
				},
			}

			s.reconcileCaddyRoutes()

			if !closer.isClosed() {
				t.Fatal("expected stale route to disconnect the SSH client")
			}
		})
	}
}

func TestCaddyReconcilerSkipsAdminAPIWithoutActiveTunnels(t *testing.T) {
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode([]caddyRoute{})
	}))
	defer ts.Close()

	s := &Server{
		caddyAdminURL: ts.URL,
		activeRoutes:  make(map[string]caddyRouteSpec),
	}
	s.reconcileCaddyRoutes()

	if got := requests.Load(); got != 0 {
		t.Fatalf("expected no admin API requests without active tunnels, got %d", got)
	}
}

func TestCaddyReconcilerLogsHealthyCheck(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]caddyRoute{{
			ID:    "tunnel-app",
			Match: []caddyMatch{{Host: []string{"app.jatus.top"}}},
			Handle: []caddyHandle{{
				Handler:   "reverse_proxy",
				Upstreams: []caddyUpstream{{Dial: "127.0.0.1:18000"}},
			}},
		}})
	}))
	defer ts.Close()

	s := &Server{
		caddyAdminURL: ts.URL,
		activeRoutes: map[string]caddyRouteSpec{
			"app": {
				Subdomain:   "app",
				Domain:      "app.jatus.top",
				BackendAddr: "127.0.0.1:18000",
				Scheme:      "http",
				Conn:        newTrackingCloser(),
			},
		},
	}

	var output bytes.Buffer
	oldWriter := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	}()

	s.reconcileCaddyRoutes()

	if got := output.String(); !strings.Contains(got, "checked 1 active route(s), all healthy") {
		t.Fatalf("expected healthy check summary in logs, got %q", got)
	}
}

func TestCaddyReconcilerLoopDisconnectsClient(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]caddyRoute{})
	}))
	defer ts.Close()

	closer := newTrackingCloser()
	s := &Server{
		caddyAdminURL: ts.URL,
		abuseTracker:  NewAbuseTracker(),
		activeRoutes: map[string]caddyRouteSpec{
			"app": {
				Subdomain:   "app",
				Domain:      "app.jatus.top",
				BackendAddr: "127.0.0.1:18000",
				Scheme:      "http",
				Conn:        closer,
			},
		},
	}
	s.StartCaddyReconciler(10 * time.Millisecond)
	defer s.Stop()

	select {
	case <-closer.closed:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reconciler to disconnect client")
	}
}

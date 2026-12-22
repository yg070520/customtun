package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"tunnl.gg/internal/config"
)

// caddyHTTPClient is used for all Caddy Admin API requests. A timeout prevents
// a stuck admin endpoint from holding caddyMu forever.
var caddyHTTPClient = &http.Client{Timeout: 10 * time.Second}

type caddyRoute struct {
	ID       string        `json:"@id"`
	Match    []caddyMatch  `json:"match"`
	Handle   []caddyHandle `json:"handle"`
	Terminal bool          `json:"terminal"`
}

type caddyMatch struct {
	Host []string `json:"host"`
}

type caddyHandle struct {
	Handler   string          `json:"handler"`
	Upstreams []caddyUpstream `json:"upstreams"`
	Transport *caddyTransport `json:"transport,omitempty"`
}

type caddyUpstream struct {
	Dial string `json:"dial"`
}

type caddyTransport struct {
	Protocol string    `json:"protocol"`
	TLS      *caddyTLS `json:"tls,omitempty"`
}

type caddyTLS struct {
	InsecureSkipVerify bool `json:"insecure_skip_verify"`
}

// caddyRouteSpec is the desired Caddy route for an active tunnel.
type caddyRouteSpec struct {
	Subdomain   string
	Domain      string
	BackendAddr string
	Scheme      string
	Conn        io.Closer
}

// setRouteSpecLocked records the desired route while caddyMu is held, keeping
// the route state and Caddy Admin API state consistent for the reconciler.
func (s *Server) setRouteSpecLocked(spec caddyRouteSpec) {
	s.mu.Lock()
	if s.activeRoutes == nil {
		s.activeRoutes = make(map[string]caddyRouteSpec)
	}
	s.activeRoutes[spec.Subdomain] = spec
	s.mu.Unlock()
}

// DeleteRouteSpec forgets the desired Caddy route for a tunnel.
func (s *Server) DeleteRouteSpec(subdomain string) {
	s.mu.Lock()
	delete(s.activeRoutes, subdomain)
	s.mu.Unlock()
}

// registerTunnelRoute registers a route and records its live SSH connection as
// one operation from the reconciler's point of view.
func (s *Server) registerTunnelRoute(subdomain, domain, backendAddr, scheme string, conn io.Closer) error {
	s.caddyMu.Lock()
	defer s.caddyMu.Unlock()

	if err := s.registerCaddyRouteLocked(subdomain, domain, backendAddr, scheme); err != nil {
		return err
	}
	s.setRouteSpecLocked(caddyRouteSpec{
		Subdomain:   subdomain,
		Domain:      domain,
		BackendAddr: backendAddr,
		Scheme:      scheme,
		Conn:        conn,
	})
	return nil
}

// replaceTunnelRoute replaces a route without exposing a temporary missing
// route to the reconciler, then records the new route state.
func (s *Server) replaceTunnelRoute(subdomain, domain, backendAddr, scheme string, conn io.Closer) error {
	s.caddyMu.Lock()
	defer s.caddyMu.Unlock()

	if err := s.removeCaddyRouteLocked(subdomain); err != nil {
		return err
	}
	if err := s.registerCaddyRouteLocked(subdomain, domain, backendAddr, scheme); err != nil {
		return err
	}
	s.setRouteSpecLocked(caddyRouteSpec{
		Subdomain:   subdomain,
		Domain:      domain,
		BackendAddr: backendAddr,
		Scheme:      scheme,
		Conn:        conn,
	})
	return nil
}

// registerCaddyRoute adds a reverse proxy route to Caddy for the given subdomain.
// The route proxies traffic from `domain` to `backendAddr` (e.g. 127.0.0.1:xxxxx).
// scheme should be "http" or "https"; when "https", a TLS transport is added.
func (s *Server) registerCaddyRoute(subdomain, domain, backendAddr, scheme string) error {
	// Caddy resolves @id paths to array indices before applying a mutation.
	// Concurrent admin requests can therefore act on stale indices and delete
	// unrelated routes. Serialize every mutation and wait for the full HTTP
	// response before allowing the next one.
	s.caddyMu.Lock()
	defer s.caddyMu.Unlock()
	return s.registerCaddyRouteLocked(subdomain, domain, backendAddr, scheme)
}

// registerCaddyRouteLocked performs the PUT while the caller holds caddyMu.
func (s *Server) registerCaddyRouteLocked(subdomain, domain, backendAddr, scheme string) error {
	handle := caddyHandle{
		Handler:   "reverse_proxy",
		Upstreams: []caddyUpstream{{Dial: backendAddr}},
	}
	if scheme == "https" {
		handle.Transport = &caddyTransport{
			Protocol: "http",
			TLS:      &caddyTLS{InsecureSkipVerify: true},
		}
	}
	route := caddyRoute{
		ID:       "tunnel-" + subdomain,
		Match:    []caddyMatch{{Host: []string{domain}}},
		Handle:   []caddyHandle{handle},
		Terminal: true,
	}

	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("failed to marshal route: %w", err)
	}

	url := s.caddyAdminURL + "/config/apps/http/servers/srv0/routes/0"
	req, err := http.NewRequest("PUT", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := caddyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy API unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("caddy returned status %d: %s", resp.StatusCode, string(respBody))
	}

	return nil
}

// probeScheme detects whether the backend at addr speaks HTTP or HTTPS.
// It sends a plain HTTP GET to the address; if the backend requires TLS
// (evidenced by a TLS-bytes error or an HTTP 400 body mentioning SSL/HTTPS),
// it returns "https". Otherwise it returns "http".
func probeScheme(addr string) string {
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get("http://" + addr + "/")
	if err == nil {
		defer resp.Body.Close()
		// Some HTTPS servers (nginx, Apache) respond with HTTP 400 and a body
		// like "The plain HTTP request was sent to HTTPS port".
		if resp.StatusCode == http.StatusBadRequest {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			lower := strings.ToLower(string(body))
			if strings.Contains(lower, "ssl") || strings.Contains(lower, "https") {
				return "https"
			}
		}
		return "http"
	}

	// If the HTTP client received TLS bytes in response to a plain HTTP request,
	// the error message contains "malformed HTTP response".
	if strings.Contains(err.Error(), "malformed HTTP response") {
		return "https"
	}

	return "http"
}

// removeCaddyRoute removes a previously registered Caddy route by its @id.
func (s *Server) removeCaddyRoute(subdomain string) error {
	// See registerCaddyRoute: serialize all mutations so Caddy never has to
	// handle two concurrent deletions whose @id -> index lookups can conflict.
	s.caddyMu.Lock()
	defer s.caddyMu.Unlock()
	return s.removeCaddyRouteLocked(subdomain)
}

// removeCaddyRouteLocked performs the DELETE while the caller holds caddyMu.
func (s *Server) removeCaddyRouteLocked(subdomain string) error {
	url := s.caddyAdminURL + "/id/tunnel-" + subdomain
	req, err := http.NewRequest("DELETE", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := caddyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy API unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// The route is already gone, which satisfies the caller's intent.
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("caddy returned status %d: %s", resp.StatusCode, string(respBody))
	}

	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// StartCaddyReconciler starts a low-frequency background loop that verifies
// all active tunnels still have their route in Caddy. If a route is missing or
// stale, it disconnects that tunnel's SSH client so autossh can reconnect and
// register a fresh route.
func (s *Server) StartCaddyReconciler(interval time.Duration) {
	if interval <= 0 {
		interval = config.CaddyReconcileInterval
	}
	s.reconcileStop = make(chan struct{})
	s.reconcileDone = make(chan struct{})
	go s.caddyReconcileLoop(interval)
}

func (s *Server) caddyReconcileLoop(interval time.Duration) {
	defer close(s.reconcileDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	s.reconcileCaddyRoutes()
	for {
		select {
		case <-s.reconcileStop:
			return
		case <-ticker.C:
			s.reconcileCaddyRoutes()
		}
	}
}

// reconcileCaddyRoutes compares the desired routes with Caddy's live route
// table. It never mutates Caddy; an unhealthy tunnel is disconnected instead so
// its client can reconnect and register the route again.
func (s *Server) reconcileCaddyRoutes() {
	checked, unhealthy, err := s.findUnhealthyRoutes()
	if checked == 0 {
		return
	}
	if err != nil {
		log.Printf("Caddy reconcile: checked %d active route(s), failed to read routes: %v", checked, err)
		return
	}

	for _, spec := range unhealthy {
		log.Printf("Caddy reconcile: route for %s is missing or stale; disconnecting client", spec.Domain)
		if spec.Conn != nil {
			if err := spec.Conn.Close(); err != nil {
				log.Printf("Caddy reconcile: failed to disconnect client for %s: %v", spec.Domain, err)
			}
		}
	}

	if len(unhealthy) == 0 {
		log.Printf("Caddy reconcile: checked %d active route(s), all healthy", checked)
		return
	}
	log.Printf("Caddy reconcile: checked %d active route(s), disconnecting %d unhealthy route(s)", checked, len(unhealthy))
}

func (s *Server) findUnhealthyRoutes() (int, []caddyRouteSpec, error) {
	s.caddyMu.Lock()
	defer s.caddyMu.Unlock()

	s.mu.RLock()
	specs := make([]caddyRouteSpec, 0, len(s.activeRoutes))
	for _, spec := range s.activeRoutes {
		specs = append(specs, spec)
	}
	s.mu.RUnlock()

	// No active tunnels: avoid touching the admin API at all.
	if len(specs) == 0 {
		return 0, nil, nil
	}

	routes, err := s.getCaddyRoutesLocked()
	if err != nil {
		return len(specs), nil, err
	}

	existing := make(map[string]caddyRoute, len(routes))
	for _, route := range routes {
		if strings.HasPrefix(route.ID, "tunnel-") {
			existing[route.ID] = route
		}
	}

	var unhealthy []caddyRouteSpec
	for _, spec := range specs {
		id := "tunnel-" + spec.Subdomain
		cur, ok := existing[id]
		if ok && caddyRouteMatches(cur, spec) {
			continue
		}
		unhealthy = append(unhealthy, spec)
	}
	return len(specs), unhealthy, nil
}

// getCaddyRoutesLocked reads the current srv0 routes while holding caddyMu.
func (s *Server) getCaddyRoutesLocked() ([]caddyRoute, error) {
	url := s.caddyAdminURL + "/config/apps/http/servers/srv0/routes"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := caddyHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("caddy API unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("caddy returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var routes []caddyRoute
	if err := json.NewDecoder(resp.Body).Decode(&routes); err != nil {
		return nil, fmt.Errorf("failed to decode routes: %w", err)
	}
	return routes, nil
}

// caddyRouteMatches reports whether an existing Caddy route matches the spec.
func caddyRouteMatches(route caddyRoute, spec caddyRouteSpec) bool {
	if len(route.Match) == 0 || len(route.Match[0].Host) == 0 || route.Match[0].Host[0] != spec.Domain {
		return false
	}
	if len(route.Handle) == 0 {
		return false
	}
	handle := route.Handle[0]
	if handle.Handler != "reverse_proxy" || len(handle.Upstreams) == 0 || handle.Upstreams[0].Dial != spec.BackendAddr {
		return false
	}
	hasTLS := handle.Transport != nil && handle.Transport.TLS != nil
	return hasTLS == (spec.Scheme == "https")
}

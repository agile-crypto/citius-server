//go:build integration && zitadel

package auth_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestREST_LiveZitadel is TC-21 (citius-server#32): over REST, a live
// Zitadel token is accepted and no token is 401. It needs the server
// started with -http-addr and CITIUS_HTTP_ADDR set to that address.
func TestREST_LiveZitadel(t *testing.T) {
	addr := requireEnv(t, "CITIUS_HTTP_ADDR")
	caPath := requireEnv(t, "CITIUS_TLS_CA")
	caPem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read ca bundle %s: %v", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPem) {
		t.Fatalf("parse ca bundle %s: no certs", caPath)
	}
	serverName := os.Getenv("CITIUS_TLS_SERVER_NAME")
	if serverName == "" {
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil && h != "" {
			serverName = h
		}
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12},
	}}

	get := func(token string) int {
		req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/v1/templates", nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET /v1/templates: %v", err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}

	if got := get(""); got != http.StatusUnauthorized {
		t.Fatalf("no token: got %d, want 401", got)
	}
	if got := get(fetchToken(t, "SVC_ADMIN_TOKEN_ENDPOINT")); got != http.StatusOK {
		t.Fatalf("admin token: got %d, want 200", got)
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustServer(t *testing.T, stateFile, apiKey, publicURL string) *Server {
	t.Helper()
	s, err := NewServer(stateFile, apiKey, publicURL)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s
}

func TestHealthDoesNotRequireAuth(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %+v", w.Header())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q", w.Header().Get("Cache-Control"))
	}
}

func TestHealthRejectsNonGet(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	r := httptest.NewRequest(http.MethodPost, "/health", nil)
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("status=%d allow=%q", w.Code, w.Header().Get("Allow"))
	}
}

func TestUIAPIRequiresBearerKey(t *testing.T) {
	s := mustServer(t, "", "secret", "http://cas.test")
	for _, auth := range []string{"", "Bearer wrong", "Basic secret", "Bearer", "Bearer secret extra", "secret"} {
		r := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("auth=%q status=%d", auth, w.Code)
		}
	}
	for _, auth := range []string{"Bearer secret", "bearer secret"} {
		r := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("auth=%q status=%d body=%s", auth, w.Code, w.Body.String())
		}
	}
}

func TestAPIKeyMustBeConfigured(t *testing.T) {
	s := mustServer(t, "", "", "")
	r := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("an unset API key must fail closed, got status=%d", w.Code)
	}
}

func TestValidateAPIKey(t *testing.T) {
	for _, key := range []string{"", "short", "secret", "changeme", "aaaaaaaaaaaa", "has space value", "change-me-please"} {
		if err := validateAPIKey(key); err == nil {
			t.Errorf("validateAPIKey(%q) unexpectedly succeeded", key)
		}
	}
	if err := validateAPIKey("9f4c2b7e1a8d6c3f0e5b"); err != nil {
		t.Errorf("valid key rejected: %v", err)
	}
}

func TestParseAllowedOrigins(t *testing.T) {
	for _, raw := range []string{"*", "https://ok.example,*", "ftp://ok.example", "https://ok.example/path", "https://user:pass@ok.example", "https://ok.example\nx"} {
		if _, err := parseAllowedOrigins(raw); err == nil {
			t.Errorf("parseAllowedOrigins(%q) unexpectedly succeeded", raw)
		}
	}
	origins, err := parseAllowedOrigins(" https://panel.example , http://localhost:3000,https://panel.example ")
	if err != nil {
		t.Fatalf("parseAllowedOrigins: %v", err)
	}
	if len(origins) != 2 || origins[0] != "https://panel.example" || origins[1] != "http://localhost:3000" {
		t.Fatalf("origins=%v", origins)
	}
}

func TestCORSAllowlist(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	s.allowedOrigins = []string{"https://panel.example"}

	r := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Origin", "https://panel.example")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "https://panel.example" {
		t.Fatalf("allowed origin status=%d header=%q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}

	r = httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed origin status=%d header=%q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}

	preflight := httptest.NewRequest(http.MethodOptions, "/api/overview", nil)
	preflight.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, preflight)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disallowed preflight status=%d", w.Code)
	}

	preflight = httptest.NewRequest(http.MethodOptions, "/api/overview", nil)
	preflight.Header.Set("Origin", "https://panel.example")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, preflight)
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "https://panel.example" {
		t.Fatalf("allowed preflight status=%d header=%q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestJoinTokenAndClaimFlow(t *testing.T) {
	s := mustServer(t, "", "secret", "http://cas.test:8088")

	mint := httptest.NewRequest(http.MethodPost, "/api/join-tokens", bytes.NewBufferString(`{"name_hint":"edge-one","ttl_hours":2}`))
	mint.Header.Set("Content-Type", "application/json")
	mint.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, mint)
	if w.Code != http.StatusCreated {
		t.Fatalf("mint status=%d body=%s", w.Code, w.Body.String())
	}

	var minted struct {
		Token       string `json:"token"`
		JoinCommand string `json:"join_command"`
		Cluster     struct {
			Fingerprint string `json:"fingerprint"`
			JoinURL     string `json:"join_url"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if minted.Token == "" || minted.Cluster.Fingerprint == "" {
		t.Fatalf("missing token/fingerprint: %+v", minted)
	}
	if minted.Cluster.JoinURL != "http://cas.test:8088" {
		t.Fatalf("join_url=%s", minted.Cluster.JoinURL)
	}
	if !strings.Contains(minted.JoinCommand, "'edge-one'") {
		t.Fatalf("join_command not shell quoted: %s", minted.JoinCommand)
	}

	body, _ := json.Marshal(map[string]string{
		"token":       minted.Token,
		"name":        "edge-one",
		"endpoint":    "https://edge.example",
		"fingerprint": minted.Cluster.Fingerprint,
	})
	claim := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewBuffer(body))
	claim.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, claim)
	if w.Code != http.StatusCreated {
		t.Fatalf("claim status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"agent_key":"nga_`) {
		t.Fatalf("expected agent key in body=%s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"status":"joined"`) {
		t.Fatalf("expected joined status body=%s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "agent_key_hash") {
		t.Fatalf("agent key hash leaked in body=%s", w.Body.String())
	}

	// Token is one-time.
	reuse := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewBuffer(body))
	reuse.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, reuse)
	if w.Code != http.StatusConflict {
		t.Fatalf("reuse status=%d body=%s", w.Code, w.Body.String())
	}

	deploy := httptest.NewRequest(http.MethodPost, "/api/deployments", bytes.NewBufferString(`{"instance_id":"inst-test","version":"1.2.3"}`))
	deploy.Header.Set("Content-Type", "application/json")
	deploy.Header.Set("Authorization", "Bearer secret")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, deploy)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"status":"queued"`) {
		t.Fatalf("deploy status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestJoinRejectsFingerprintMismatch(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	mint := httptest.NewRequest(http.MethodPost, "/api/join-tokens", bytes.NewBufferString(`{"name_hint":"edge"}`))
	mint.Header.Set("Content-Type", "application/json")
	mint.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, mint)
	var minted struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &minted)

	body, _ := json.Marshal(map[string]string{
		"token":       minted.Token,
		"name":        "edge",
		"endpoint":    "https://edge.example",
		"fingerprint": "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF",
	})
	claim := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewBuffer(body))
	claim.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, claim)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestJoinRequiresFingerprint(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	mint := httptest.NewRequest(http.MethodPost, "/api/join-tokens", bytes.NewBufferString(`{"name_hint":"edge"}`))
	mint.Header.Set("Content-Type", "application/json")
	mint.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, mint)
	var minted struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &minted)

	// A valid token with no fingerprint must not be enough to join.
	body, _ := json.Marshal(map[string]string{
		"token":    minted.Token,
		"name":     "edge",
		"endpoint": "https://edge.example",
	})
	claim := httptest.NewRequest(http.MethodPost, "/api/join", bytes.NewBuffer(body))
	claim.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, claim)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestStrictJSONDecoding(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	authorized := func(method, path, contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		return w
	}

	if w := authorized(http.MethodPost, "/api/join-tokens", "", `{"name_hint":"edge"}`); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("missing content-type: status=%d", w.Code)
	}
	if w := authorized(http.MethodPost, "/api/join-tokens", "text/plain", `{"name_hint":"edge"}`); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("wrong content-type: status=%d", w.Code)
	}
	if w := authorized(http.MethodPost, "/api/join-tokens", "application/json; charset=utf-8", `{"name_hint":"edge"}`); w.Code != http.StatusCreated {
		t.Errorf("json charset: status=%d body=%s", w.Code, w.Body.String())
	}
	if w := authorized(http.MethodPost, "/api/join-tokens", "application/json", ``); w.Code != http.StatusBadRequest {
		t.Errorf("empty body: status=%d", w.Code)
	}
	if w := authorized(http.MethodPost, "/api/join-tokens", "application/json", `{"name_hint":"edge","extra":true}`); w.Code != http.StatusBadRequest {
		t.Errorf("unknown field: status=%d", w.Code)
	}
	if w := authorized(http.MethodPost, "/api/join-tokens", "application/json", `{"name_hint":"edge"}{"name_hint":"two"}`); w.Code != http.StatusBadRequest {
		t.Errorf("trailing json: status=%d", w.Code)
	}
	large := `{"name_hint":"` + strings.Repeat("a", maxJSONBodyBytes+10) + `"}`
	if w := authorized(http.MethodPost, "/api/join-tokens", "application/json", large); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: status=%d", w.Code)
	}
	if w := authorized(http.MethodPut, "/api/config", "application/json", `null`); w.Code != http.StatusBadRequest {
		t.Errorf("null config: status=%d", w.Code)
	}
	if w := authorized(http.MethodPut, "/api/config", "application/json", `{"dns":true}`); w.Code != http.StatusOK {
		t.Errorf("valid config: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestRouteAndMethodStrictness(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	req := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		return w
	}
	if w := req(http.MethodPost, "/api/overview"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("overview POST status=%d", w.Code)
	}
	if w := req(http.MethodGet, "/api/unknown"); w.Code != http.StatusNotFound {
		t.Errorf("unknown path status=%d", w.Code)
	}
	if w := req(http.MethodGet, "/api/../health"); w.Code != http.StatusNotFound && w.Code != http.StatusOK {
		// httptest does not clean the path before routing; either a clean
		// rejection or the health route is acceptable, never an admin leak.
		t.Errorf("traversal status=%d body=%s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/not-api"); w.Code != http.StatusNotFound {
		t.Errorf("non-api path status=%d", w.Code)
	}
	if w := req(http.MethodPost, "/api/instances"); w.Code != http.StatusBadRequest {
		t.Errorf("instances POST status=%d", w.Code)
	}
	if w := req(http.MethodDelete, "/api/instances/inst-1"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("instances DELETE status=%d", w.Code)
	}
}

func TestStatePersistencePermissionsAndCorruption(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "data", "cas.json")
	s := mustServer(t, stateFile, "long-enough-key", "https://cas.example")
	if s.state.Cluster.ID == "" || s.state.Cluster.Fingerprint == "" {
		t.Fatalf("cluster not initialized: %+v", s.state.Cluster)
	}
	info, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat state: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode=%o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(stateFile))
	if err != nil {
		t.Fatalf("stat state dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode=%o", dirInfo.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(stateFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".cas-state-") {
			t.Fatalf("leftover temp state file: %s", entry.Name())
		}
	}

	// Reload must preserve cluster identity.
	s2 := mustServer(t, stateFile, "long-enough-key", "https://cas.example")
	if s2.state.Cluster.ID != s.state.Cluster.ID || s2.state.Cluster.Secret != s.state.Cluster.Secret {
		t.Fatalf("reloaded cluster mismatch")
	}

	if err := os.WriteFile(stateFile, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(stateFile, "long-enough-key", ""); err == nil {
		t.Fatal("corrupt state file must fail closed")
	}

	oversized := bytes.Repeat([]byte(" "), maxStateFileBytes+1)
	if err := os.WriteFile(stateFile, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(stateFile, "long-enough-key", ""); err == nil {
		t.Fatal("oversized state file must be rejected")
	}
}

func TestShellQuote(t *testing.T) {
	got := shellQuote("a'b c")
	want := `'a'\''b c'`
	if got != want {
		t.Fatalf("shellQuote=%q want=%q", got, want)
	}
}

func TestValidationHelpers(t *testing.T) {
	if _, err := validateName("bad\x00name"); err == nil {
		t.Error("control chars in name accepted")
	}
	if _, err := validateName(strings.Repeat("a", maxNameLength+1)); err == nil {
		t.Error("oversized name accepted")
	}
	for _, endpoint := range []string{"ftp://example.com", "https://user:pass@example.com", "javascript:alert(1)", "https://example.com/\nfoo", "mongodb://user:pass@mongodb:27017"} {
		if _, err := validateEndpoint(endpoint); err == nil {
			t.Errorf("endpoint %q accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"https://edge.example.com", "http://cas-api:8088", "mongodb://mongodb:27017"} {
		if _, err := validateEndpoint(endpoint); err != nil {
			t.Errorf("endpoint %q rejected: %v", endpoint, err)
		}
	}
	if _, err := validateVersion("1.2.3; rm -rf /"); err == nil {
		t.Error("malicious version accepted")
	}
}

// TestJoinURLIgnoresHostHeader proves the join URL (which is embedded alongside
// the plaintext token in `join_command`) is never derived from a client-supplied
// Host header. Before the fix, omitting CAS_PUBLIC_URL let an attacker set
// `Host: evil.example` and receive a command that directed the operator's shell
// at that host.
func TestJoinURLIgnoresHostHeader(t *testing.T) {
	s := mustServer(t, "", "secret", "")
	s.setListenAddress(":8088")

	mint := httptest.NewRequest(http.MethodPost, "/api/join-tokens", bytes.NewBufferString(`{"name_hint":"edge"}`))
	mint.Header.Set("Content-Type", "application/json")
	mint.Header.Set("Authorization", "Bearer secret")
	mint.Host = "evil.example"
	mint.Header.Set("Host", "evil.example")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, mint)
	if w.Code != http.StatusCreated {
		t.Fatalf("mint status=%d body=%s", w.Code, w.Body.String())
	}

	var minted struct {
		JoinCommand string `json:"join_command"`
		Cluster     struct {
			JoinURL string `json:"join_url"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(minted.Cluster.JoinURL, "evil.example") {
		t.Fatalf("join_url trusted the Host header: %s", minted.Cluster.JoinURL)
	}
	if strings.Contains(minted.JoinCommand, "evil.example") {
		t.Fatalf("join_command trusted the Host header: %s", minted.JoinCommand)
	}
	if minted.Cluster.JoinURL != "http://127.0.0.1:8088" {
		t.Fatalf("unexpected join_url fallback: %s", minted.Cluster.JoinURL)
	}
}

// TestExplicitPublicURLWins ensures an operator-configured CAS_PUBLIC_URL is
// still used verbatim, since that is how the shipped compose stack publishes a
// stable, correct address.
func TestExplicitPublicURLWins(t *testing.T) {
	s := mustServer(t, "", "secret", "https://cas.netgoat.example")
	mint := httptest.NewRequest(http.MethodPost, "/api/join-tokens", bytes.NewBufferString(`{"name_hint":"edge"}`))
	mint.Header.Set("Content-Type", "application/json")
	mint.Header.Set("Authorization", "Bearer secret")
	mint.Host = "evil.example"
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, mint)

	var minted struct {
		Cluster struct {
			JoinURL string `json:"join_url"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if minted.Cluster.JoinURL != "https://cas.netgoat.example" {
		t.Fatalf("join_url=%s", minted.Cluster.JoinURL)
	}
}

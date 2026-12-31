package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxJSONBodyBytes  = 1 << 20
	maxStateFileBytes = 4 << 20
	maxNameLength     = 128
	maxEndpointLength = 2048
	maxVersionLength  = 64
	maxAuditEntries   = 5000
)

var (
	errBodyTooLarge         = errors.New("request body too large")
	errUnsupportedMediaType = errors.New("content-type must be application/json")
	errEmptyBody            = errors.New("request body is required")
	errInvalidJSON          = errors.New("invalid JSON body")
	errTrailingJSON         = errors.New("request body must contain one JSON object")
)

type Cluster struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Secret      string `json:"secret"`
}

type Instance struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Endpoint     string     `json:"endpoint"`
	Status       string     `json:"status"`
	AgentKeyHint string     `json:"agent_key_hint,omitempty"`
	AgentKeyHash string     `json:"agent_key_hash,omitempty"`
	NodeFP       string     `json:"node_fingerprint,omitempty"`
	JoinedAt     *time.Time `json:"joined_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type JoinToken struct {
	ID        string     `json:"id"`
	NameHint  string     `json:"name_hint"`
	TokenHash string     `json:"token_hash"`
	TokenHint string     `json:"token_hint"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	UsedBy    string     `json:"used_by,omitempty"`
	Revoked   bool       `json:"revoked"`
	CreatedAt time.Time  `json:"created_at"`
}

type Deployment struct {
	ID         string    `json:"id"`
	InstanceID string    `json:"instance_id"`
	Version    string    `json:"version"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

type AuditEntry struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	CreatedAt time.Time `json:"created_at"`
}

type state struct {
	Cluster     Cluster        `json:"cluster"`
	Instances   []Instance     `json:"instances"`
	JoinTokens  []JoinToken    `json:"join_tokens"`
	Config      map[string]any `json:"config"`
	Deployments []Deployment   `json:"deployments"`
	Audit       []AuditEntry   `json:"audit"`
}

type Server struct {
	mu             sync.RWMutex
	state          state
	stateFile      string
	apiKey         string
	publicURL      string
	localBaseURL   string
	allowedOrigins []string
}

func NewServer(stateFile, apiKey, publicURL string) (*Server, error) {
	s := &Server{stateFile: stateFile, apiKey: apiKey, publicURL: strings.TrimRight(strings.TrimSpace(publicURL), "/")}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// setListenAddress records the address the HTTP server binds to so that join
// URLs can fall back to a request-independent value when CAS_PUBLIC_URL is
// unset.
func (s *Server) setListenAddress(addr string) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	s.localBaseURL = "http://" + net.JoinHostPort(host, port)
}

// parseAllowedOrigins reads a comma-separated CORS allowlist. Wildcards are
// rejected because reflecting arbitrary origins would let any website drive
// the administrative API from a victim's browser.
func parseAllowedOrigins(raw string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		if origin == "*" || strings.Contains(origin, "*") {
			return nil, errors.New("CAS_ALLOWED_ORIGINS must not contain wildcard origins")
		}
		if strings.ContainsAny(origin, " \t\r\n") {
			return nil, errors.New("CAS_ALLOWED_ORIGINS contains an invalid origin")
		}
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
			parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("CAS_ALLOWED_ORIGINS contains invalid origin %q", origin)
		}
		if _, ok := seen[origin]; ok {
			continue
		}
		seen[origin] = struct{}{}
		out = append(out, origin)
	}
	return out, nil
}

func validateAPIKey(key string) error {
	if key == "" {
		return errors.New("CAS_API_KEY is required: refusing to start an unauthenticated control-plane API")
	}
	if len(key) < 12 {
		return errors.New("CAS_API_KEY must be at least 12 characters")
	}
	if strings.ContainsAny(key, " \t\r\n") {
		return errors.New("CAS_API_KEY must not contain whitespace")
	}
	weak := strings.ToLower(key)
	for _, candidate := range []string{"secret", "password", "changeme", "change-me", "admin", "replace-with-a-long-random-key", "your-api-key"} {
		if weak == candidate || strings.Contains(weak, "change-me") || strings.Contains(weak, "changeme") {
			return errors.New("CAS_API_KEY is a placeholder or weak value")
		}
	}
	first := key[0]
	allSame := true
	for i := 1; i < len(key); i++ {
		if key[i] != first {
			allSame = false
			break
		}
	}
	if allSame {
		return errors.New("CAS_API_KEY is a placeholder or weak value")
	}
	return nil
}

func (s *Server) normalize() {
	if s.state.Instances == nil {
		s.state.Instances = []Instance{}
	}
	if s.state.JoinTokens == nil {
		s.state.JoinTokens = []JoinToken{}
	}
	if s.state.Deployments == nil {
		s.state.Deployments = []Deployment{}
	}
	if s.state.Audit == nil {
		s.state.Audit = []AuditEntry{}
	}
	if s.state.Config == nil {
		s.state.Config = map[string]any{}
	}
	if s.state.Cluster.ID == "" || s.state.Cluster.Secret == "" || s.state.Cluster.Fingerprint == "" {
		s.ensureClusterLocked()
	}
}

func (s *Server) ensureClusterLocked() {
	if s.state.Cluster.Secret == "" {
		s.state.Cluster.Secret = newSecret(32)
	}
	if s.state.Cluster.ID == "" {
		s.state.Cluster.ID = newID("cluster")
	}
	sum := sha256.Sum256([]byte(s.state.Cluster.Secret + ":" + s.state.Cluster.ID))
	s.state.Cluster.Fingerprint = formatFingerprint(sum[:])
}

func (s *Server) load() error {
	if s.stateFile == "" {
		s.normalize()
		return nil
	}
	info, err := os.Stat(s.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		s.normalize()
		if err := s.persistLocked(); err != nil {
			return fmt.Errorf("initialize state file: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read state file metadata: %w", err)
	}
	if info.Size() > maxStateFileBytes {
		return fmt.Errorf("state file exceeds %d bytes", maxStateFileBytes)
	}
	data, err := os.ReadFile(s.stateFile)
	if err != nil {
		return fmt.Errorf("read state file: %w", err)
	}
	if err := json.Unmarshal(data, &s.state); err != nil {
		return fmt.Errorf("decode state file: %w", err)
	}
	s.normalize()
	if err := os.Chmod(s.stateFile, 0o600); err != nil {
		return fmt.Errorf("restrict state file permissions: %w", err)
	}
	return nil
}

func (s *Server) persistLocked() error {
	if s.stateFile == "" {
		return nil
	}
	dir := filepath.Dir(s.stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".cas-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.stateFile); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if dirHandle, err := os.Open(dir); err == nil {
		_ = dirHandle.Sync()
		_ = dirHandle.Close()
	}
	return nil
}

func (s *Server) cloneStateLocked() state {
	cp := s.state
	cp.Instances = append([]Instance(nil), s.state.Instances...)
	cp.JoinTokens = append([]JoinToken(nil), s.state.JoinTokens...)
	cp.Deployments = append([]Deployment(nil), s.state.Deployments...)
	cp.Audit = append([]AuditEntry(nil), s.state.Audit...)
	cp.Config = make(map[string]any, len(s.state.Config))
	for key, value := range s.state.Config {
		cp.Config[key] = value
	}
	return cp
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable")
	}
	return b
}

func newID(prefix string) string {
	return prefix + "-" + hex.EncodeToString(randomBytes(8))
}

func newSecret(n int) string {
	return hex.EncodeToString(randomBytes(n))
}

func hashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// secureEqual compares secrets using fixed-size hashes so input lengths do not
// influence timing or permit trivial prefix matching.
func secureEqual(left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	leftHash := sha256.Sum256([]byte(left))
	rightHash := sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(leftHash[:], rightHash[:]) == 1
}

func formatFingerprint(raw []byte) string {
	hexed := strings.ToUpper(hex.EncodeToString(raw[:16]))
	parts := make([]string, 0, 8)
	for i := 0; i < len(hexed); i += 2 {
		parts = append(parts, hexed[i:i+2])
	}
	return strings.Join(parts, ":")
}

func tokenHint(token string) string {
	if len(token) <= 12 {
		return token
	}
	return token[:10] + "…" + token[len(token)-4:]
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func errorResponse(w http.ResponseWriter, status int, message string) {
	jsonResponse(w, status, map[string]string{"error": message})
}

func methodNotAllowed(w http.ResponseWriter, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if contentType != "application/json" && !strings.HasSuffix(contentType, "+json") {
		return errUnsupportedMediaType
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errBodyTooLarge
		}
		if errors.Is(err, io.EOF) {
			return errEmptyBody
		}
		return errInvalidJSON
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errBodyTooLarge
		}
		return errTrailingJSON
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBodyTooLarge):
		errorResponse(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, errUnsupportedMediaType):
		errorResponse(w, http.StatusUnsupportedMediaType, err.Error())
	case errors.Is(err, errEmptyBody):
		errorResponse(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errTrailingJSON):
		errorResponse(w, http.StatusBadRequest, err.Error())
	default:
		errorResponse(w, http.StatusBadRequest, errInvalidJSON.Error())
	}
}

func hasControlChars(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateName(value string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" {
		return "", errors.New("name is required")
	}
	if len(name) > maxNameLength {
		return "", fmt.Errorf("name must not exceed %d characters", maxNameLength)
	}
	if hasControlChars(name) {
		return "", errors.New("name contains invalid control characters")
	}
	return name, nil
}

func validateEndpoint(value string) (string, error) {
	endpoint := strings.TrimSpace(value)
	if endpoint == "" {
		return "", errors.New("endpoint is required")
	}
	if len(endpoint) > maxEndpointLength || hasControlChars(endpoint) {
		return "", errors.New("endpoint is invalid")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "mongodb") || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("endpoint must be a valid http(s) or mongodb URL")
	}
	return endpoint, nil
}

func validateVersion(value string) (string, error) {
	version := strings.TrimSpace(value)
	if version == "" {
		return "", errors.New("version is required")
	}
	if len(version) > maxVersionLength || hasControlChars(version) {
		return "", errors.New("version is invalid")
	}
	for _, r := range version {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '+') {
			return "", errors.New("version contains unsupported characters")
		}
	}
	return version, nil
}

func validateInstanceID(value string) (string, error) {
	id := strings.TrimSpace(value)
	if id == "" {
		return "", errors.New("instance_id is required")
	}
	if len(id) > 128 || hasControlChars(id) {
		return "", errors.New("instance_id is invalid")
	}
	return id, nil
}

// authorized fails closed: an unset key locks the admin API rather than
// opening every endpoint to anyone who can reach the port.
func (s *Server) authorized(r *http.Request) bool {
	if s.apiKey == "" {
		return false
	}
	scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || value == "" || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	return secureEqual(value, s.apiKey)
}

func (s *Server) joinBaseURL(r *http.Request) string {
	if s.publicURL != "" {
		return s.publicURL
	}
	// The join URL is embedded in a `netgoat-agent join` command together with
	// the plaintext token, so it must never be derived from a client-supplied
	// `Host` header: a poisoned header would point an operator's shell at an
	// attacker. When no public URL is configured we fall back to the server's
	// own listen address (loopback in the shipped topology), which is stable
	// and cannot be influenced by the request.
	return s.fallbackURL()
}

func (s *Server) clusterPublic(r *http.Request) map[string]string {
	return map[string]string{
		"id":          s.state.Cluster.ID,
		"fingerprint": s.state.Cluster.Fingerprint,
		"join_url":    s.joinBaseURL(r),
	}
}

// fallbackURL returns the server's own advertised base URL when no explicit
// public URL is configured. It is derived from the listen address, never from a
// request header.
func (s *Server) fallbackURL() string {
	if s.localBaseURL != "" {
		return s.localBaseURL
	}
	return "http://127.0.0.1:8088"
}

// recoverPanics keeps a single malformed request from taking down the control plane.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic handling %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				errorResponse(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// allowedOrigin returns only origins operators explicitly trust. Wildcards are
// never honored because they would let any website drive the admin API.
func (s *Server) allowedOrigin(origin string) string {
	if origin == "" || strings.ContainsAny(origin, " \t\r\n") {
		return ""
	}
	for _, candidate := range s.allowedOrigins {
		if candidate != "" && candidate != "*" && candidate == origin {
			return origin
		}
	}
	return ""
}

func (s *Server) handler() http.Handler {
	return recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Add("Vary", "Origin")

		origin := r.Header.Get("Origin")
		if origin != "" {
			allowed := s.allowedOrigin(origin)
			if allowed == "" {
				errorResponse(w, http.StatusForbidden, "origin not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", allowed)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.URL.Path == "/health" || r.URL.Path == "/" {
			if r.Method != http.MethodGet {
				methodNotAllowed(w, http.MethodGet)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]any{"status": "ok", "service": "netgoat-cas-api", "version": "1.1.0"})
			return
		}

		// Public join claim — authenticated by one-time join token, not admin key.
		if r.URL.Path == "/api/join" {
			if r.Method != http.MethodPost {
				methodNotAllowed(w, http.MethodPost)
				return
			}
			s.joinClaim(w, r)
			return
		}

		if !strings.HasPrefix(r.URL.Path, "/api/") {
			errorResponse(w, http.StatusNotFound, "not found")
			return
		}
		if !s.authorized(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="netgoat-cas-api"`)
			errorResponse(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		s.routeAPI(w, r)
	}))
}

func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.Path, "/api/")
	if raw == "" || strings.Contains(raw, "//") || strings.Contains(raw, "..") {
		errorResponse(w, http.StatusNotFound, "not found")
		return
	}
	parts := strings.Split(strings.Trim(raw, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		errorResponse(w, http.StatusNotFound, "not found")
		return
	}
	switch parts[0] {
	case "overview":
		if len(parts) != 1 {
			errorResponse(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		pending := 0
		for _, t := range s.state.JoinTokens {
			if !t.Revoked && t.UsedAt == nil && time.Now().Before(t.ExpiresAt) {
				pending++
			}
		}
		jsonResponse(w, http.StatusOK, map[string]int{
			"instances":     len(s.state.Instances),
			"deployments":   len(s.state.Deployments),
			"audit_entries": len(s.state.Audit),
			"pending_joins": pending,
		})
	case "cluster":
		if len(parts) != 1 {
			errorResponse(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		jsonResponse(w, http.StatusOK, s.clusterPublic(r))
	case "join-tokens":
		s.joinTokens(w, r, parts[1:])
	case "instances":
		s.instances(w, r, parts[1:])
	case "config":
		if len(parts) != 1 {
			errorResponse(w, http.StatusNotFound, "not found")
			return
		}
		s.config(w, r)
	case "deployments":
		if len(parts) != 1 {
			errorResponse(w, http.StatusNotFound, "not found")
			return
		}
		s.deployments(w, r)
	case "audit":
		if len(parts) != 1 {
			errorResponse(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		jsonResponse(w, http.StatusOK, s.state.Audit)
	default:
		errorResponse(w, http.StatusNotFound, "not found")
	}
}

type mintJoinInput struct {
	NameHint     string `json:"name_hint"`
	TTLHours     int    `json:"ttl_hours"`
	ExpectedName string `json:"expected_name"`
}

func (s *Server) joinTokens(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 0 && r.Method == http.MethodGet {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]map[string]any, 0, len(s.state.JoinTokens))
		now := time.Now().UTC()
		for _, t := range s.state.JoinTokens {
			status := "pending"
			if t.Revoked {
				status = "revoked"
			} else if t.UsedAt != nil {
				status = "used"
			} else if now.After(t.ExpiresAt) {
				status = "expired"
			}
			out = append(out, map[string]any{
				"id":         t.ID,
				"name_hint":  t.NameHint,
				"token_hint": t.TokenHint,
				"expires_at": t.ExpiresAt,
				"used_at":    t.UsedAt,
				"used_by":    t.UsedBy,
				"revoked":    t.Revoked,
				"created_at": t.CreatedAt,
				"status":     status,
			})
		}
		jsonResponse(w, http.StatusOK, out)
		return
	}

	if len(rest) == 0 && r.Method == http.MethodPost {
		var input mintJoinInput
		if err := decodeJSON(w, r, &input); err != nil {
			writeDecodeError(w, err)
			return
		}
		rawName := strings.TrimSpace(input.NameHint)
		if rawName == "" {
			rawName = strings.TrimSpace(input.ExpectedName)
		}
		nameHint, err := validateName(rawName)
		if err != nil {
			errorResponse(w, http.StatusBadRequest, "name_hint is required")
			return
		}
		ttl := input.TTLHours
		if ttl <= 0 {
			ttl = 24
		}
		if ttl > 168 {
			ttl = 168
		}

		plain := "ngj_" + newSecret(24)
		now := time.Now().UTC()
		token := JoinToken{
			ID:        newID("jt"),
			NameHint:  nameHint,
			TokenHash: hashSecret(plain),
			TokenHint: tokenHint(plain),
			ExpiresAt: now.Add(time.Duration(ttl) * time.Hour),
			CreatedAt: now,
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		before := s.cloneStateLocked()
		s.state.JoinTokens = append(s.state.JoinTokens, token)
		s.recordLocked("join_token.minted", token.ID)
		if err := s.persistLocked(); err != nil {
			s.state = before
			errorResponse(w, http.StatusInternalServerError, "state persistence failed")
			return
		}

		cluster := s.clusterPublic(r)
		command := fmt.Sprintf(
			"netgoat-agent join --cas %s --token %s --fingerprint %s --name %s",
			shellQuote(cluster["join_url"]),
			shellQuote(plain),
			shellQuote(cluster["fingerprint"]),
			shellQuote(nameHint),
		)
		jsonResponse(w, http.StatusCreated, map[string]any{
			"id":           token.ID,
			"token":        plain,
			"token_hint":   token.TokenHint,
			"name_hint":    token.NameHint,
			"expires_at":   token.ExpiresAt,
			"created_at":   token.CreatedAt,
			"cluster":      cluster,
			"join_command": command,
			"warning":      "Store this join token now. It is shown once and cannot be retrieved again.",
		})
		return
	}

	if len(rest) == 1 && r.Method == http.MethodDelete {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i := range s.state.JoinTokens {
			if s.state.JoinTokens[i].ID != rest[0] {
				continue
			}
			before := s.cloneStateLocked()
			s.state.JoinTokens[i].Revoked = true
			s.recordLocked("join_token.revoked", rest[0])
			if err := s.persistLocked(); err != nil {
				s.state = before
				errorResponse(w, http.StatusInternalServerError, "state persistence failed")
				return
			}
			jsonResponse(w, http.StatusOK, map[string]string{"status": "revoked", "id": rest[0]})
			return
		}
		errorResponse(w, http.StatusNotFound, "join token not found")
		return
	}

	if len(rest) == 0 {
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	if len(rest) == 1 {
		methodNotAllowed(w, http.MethodDelete)
		return
	}
	errorResponse(w, http.StatusNotFound, "not found")
}

type joinClaimInput struct {
	Token              string `json:"token"`
	JoinToken          string `json:"join_token"`
	Name               string `json:"name"`
	Endpoint           string `json:"endpoint"`
	Fingerprint        string `json:"fingerprint"`
	ClusterFingerprint string `json:"cluster_fingerprint"`
	NodeFingerprint    string `json:"node_fingerprint"`
}

func normalizeFP(value string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), " ", ""))
}

func (s *Server) joinClaim(w http.ResponseWriter, r *http.Request) {
	var input joinClaimInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeDecodeError(w, err)
		return
	}
	plain := strings.TrimSpace(input.Token)
	if plain == "" {
		plain = strings.TrimSpace(input.JoinToken)
	}
	name, nameErr := validateName(input.Name)
	endpoint, endpointErr := validateEndpoint(input.Endpoint)
	if plain == "" || len(plain) > 256 || hasControlChars(plain) {
		errorResponse(w, http.StatusBadRequest, "token is required")
		return
	}
	if nameErr != nil || endpointErr != nil {
		errorResponse(w, http.StatusBadRequest, "valid name and endpoint are required")
		return
	}
	nodeFP := strings.TrimSpace(input.NodeFingerprint)
	if len(nodeFP) > 256 || hasControlChars(nodeFP) {
		errorResponse(w, http.StatusBadRequest, "node fingerprint is invalid")
		return
	}

	providedFP := input.Fingerprint
	if providedFP == "" {
		providedFP = input.ClusterFingerprint
	}
	// Required: when the fingerprint was optional, omitting it downgraded the
	// join to token-only, so an intercepted token alone could register a node.
	if strings.TrimSpace(providedFP) == "" {
		errorResponse(w, http.StatusBadRequest, "cluster fingerprint is required")
		return
	}
	if hasControlChars(providedFP) || len(providedFP) > 256 {
		errorResponse(w, http.StatusBadRequest, "cluster fingerprint is invalid")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !secureEqual(normalizeFP(providedFP), normalizeFP(s.state.Cluster.Fingerprint)) {
		errorResponse(w, http.StatusUnauthorized, "cluster fingerprint mismatch")
		return
	}

	now := time.Now().UTC()
	candidateHash := hashSecret(plain)
	matched := -1
	for i := range s.state.JoinTokens {
		if secureEqual(s.state.JoinTokens[i].TokenHash, candidateHash) {
			matched = i
		}
	}
	if matched < 0 {
		errorResponse(w, http.StatusUnauthorized, "invalid join token")
		return
	}
	token := &s.state.JoinTokens[matched]
	if token.Revoked {
		errorResponse(w, http.StatusUnauthorized, "join token revoked")
		return
	}
	if token.UsedAt != nil {
		errorResponse(w, http.StatusConflict, "join token already used")
		return
	}
	if now.After(token.ExpiresAt) {
		errorResponse(w, http.StatusUnauthorized, "join token expired")
		return
	}

	agentKey := "nga_" + newSecret(24)
	joined := now
	item := Instance{
		ID:           newID("inst"),
		Name:         name,
		Endpoint:     endpoint,
		Status:       "joined",
		AgentKeyHint: tokenHint(agentKey),
		AgentKeyHash: hashSecret(agentKey),
		NodeFP:       nodeFP,
		JoinedAt:     &joined,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	before := s.cloneStateLocked()
	token.UsedAt = &joined
	token.UsedBy = item.ID
	s.state.Instances = append(s.state.Instances, item)
	s.recordLocked("instance.joined", item.ID)
	if err := s.persistLocked(); err != nil {
		s.state = before
		errorResponse(w, http.StatusInternalServerError, "state persistence failed")
		return
	}

	jsonResponse(w, http.StatusCreated, map[string]any{
		"instance":  publicInstance(item),
		"agent_key": agentKey,
		"cluster":   s.clusterPublic(r),
		"warning":   "Store this agent key now. It is shown once and cannot be retrieved again.",
	})
}

func publicInstance(item Instance) Instance {
	item.AgentKeyHash = ""
	return item
}

type instanceInput struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

func (s *Server) instances(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 0 && r.Method == http.MethodGet {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]Instance, 0, len(s.state.Instances))
		for _, item := range s.state.Instances {
			out = append(out, publicInstance(item))
		}
		jsonResponse(w, http.StatusOK, out)
		return
	}
	if len(rest) == 0 && r.Method == http.MethodPost {
		errorResponse(w, http.StatusBadRequest, "use POST /api/join-tokens then POST /api/join to register instances")
		return
	}
	if len(rest) == 0 {
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	if len(rest) != 1 {
		errorResponse(w, http.StatusNotFound, "not found")
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodPatch {
		methodNotAllowed(w, http.MethodGet, http.MethodPatch)
		return
	}

	var newName, newEndpoint string
	if r.Method == http.MethodPatch {
		var input instanceInput
		if err := decodeJSON(w, r, &input); err != nil {
			writeDecodeError(w, err)
			return
		}
		if strings.TrimSpace(input.Name) == "" && strings.TrimSpace(input.Endpoint) == "" {
			errorResponse(w, http.StatusBadRequest, "at least one of name or endpoint is required")
			return
		}
		if strings.TrimSpace(input.Name) != "" {
			value, err := validateName(input.Name)
			if err != nil {
				errorResponse(w, http.StatusBadRequest, err.Error())
				return
			}
			newName = value
		}
		if strings.TrimSpace(input.Endpoint) != "" {
			value, err := validateEndpoint(input.Endpoint)
			if err != nil {
				errorResponse(w, http.StatusBadRequest, err.Error())
				return
			}
			newEndpoint = value
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Instances {
		if s.state.Instances[i].ID != rest[0] {
			continue
		}
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, publicInstance(s.state.Instances[i]))
			return
		}
		before := s.cloneStateLocked()
		if newName != "" {
			s.state.Instances[i].Name = newName
		}
		if newEndpoint != "" {
			s.state.Instances[i].Endpoint = newEndpoint
		}
		s.state.Instances[i].UpdatedAt = time.Now().UTC()
		s.recordLocked("instance.updated", rest[0])
		if err := s.persistLocked(); err != nil {
			s.state = before
			errorResponse(w, http.StatusInternalServerError, "state persistence failed")
			return
		}
		jsonResponse(w, http.StatusOK, publicInstance(s.state.Instances[i]))
		return
	}
	errorResponse(w, http.StatusNotFound, "instance not found")
}

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodNotAllowed(w, http.MethodGet, http.MethodPut)
		return
	}
	if r.Method == http.MethodGet {
		s.mu.RLock()
		defer s.mu.RUnlock()
		jsonResponse(w, http.StatusOK, s.state.Config)
		return
	}
	var value map[string]any
	if err := decodeJSON(w, r, &value); err != nil {
		writeDecodeError(w, err)
		return
	}
	if value == nil {
		errorResponse(w, http.StatusBadRequest, "config must be a JSON object")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.cloneStateLocked()
	s.state.Config = value
	s.recordLocked("config.updated", "config")
	if err := s.persistLocked(); err != nil {
		s.state = before
		errorResponse(w, http.StatusInternalServerError, "state persistence failed")
		return
	}
	jsonResponse(w, http.StatusOK, s.state.Config)
}

type deploymentInput struct {
	InstanceID string `json:"instance_id"`
	Version    string `json:"version"`
}

func (s *Server) deployments(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	if r.Method == http.MethodGet {
		s.mu.RLock()
		defer s.mu.RUnlock()
		jsonResponse(w, http.StatusOK, s.state.Deployments)
		return
	}
	var input deploymentInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeDecodeError(w, err)
		return
	}
	instanceID, err := validateInstanceID(input.InstanceID)
	if err != nil {
		errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	version, err := validateVersion(input.Version)
	if err != nil {
		errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.cloneStateLocked()
	item := Deployment{ID: newID("deploy"), InstanceID: instanceID, Version: version, Status: "queued", CreatedAt: time.Now().UTC()}
	s.state.Deployments = append(s.state.Deployments, item)
	s.recordLocked("deployment.queued", item.ID)
	if err := s.persistLocked(); err != nil {
		s.state = before
		errorResponse(w, http.StatusInternalServerError, "state persistence failed")
		return
	}
	jsonResponse(w, http.StatusAccepted, item)
}

func (s *Server) recordLocked(action, resource string) {
	s.state.Audit = append(s.state.Audit, AuditEntry{ID: newID("audit"), Action: action, Resource: resource, CreatedAt: time.Now().UTC()})
	if len(s.state.Audit) > maxAuditEntries {
		s.state.Audit = append([]AuditEntry(nil), s.state.Audit[len(s.state.Audit)-maxAuditEntries:]...)
	}
}

func main() {
	addr := os.Getenv("CAS_ADDR")
	if addr == "" {
		addr = ":8088"
	}
	stateFile := os.Getenv("CAS_STATE_FILE")
	if stateFile == "" {
		stateFile = filepath.Join("data", "cas.json")
	}
	apiKey := strings.TrimSpace(os.Getenv("CAS_API_KEY"))
	if err := validateAPIKey(apiKey); err != nil {
		log.Fatal(err)
	}
	allowedOrigins, err := parseAllowedOrigins(os.Getenv("CAS_ALLOWED_ORIGINS"))
	if err != nil {
		log.Fatal(err)
	}

	server, err := NewServer(stateFile, apiKey, os.Getenv("CAS_PUBLIC_URL"))
	if err != nil {
		log.Fatalf("initialize CAS state: %v", err)
	}
	server.setListenAddress(addr)
	server.allowedOrigins = allowedOrigins

	srv := &http.Server{
		Addr:              addr,
		Handler:           server.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serveErrors := make(chan error, 1)
	go func() {
		log.Printf("CAS API listening on %s (cluster %s)", addr, server.state.Cluster.ID)
		serveErrors <- srv.ListenAndServe()
	}()

	exitCode := 0
	select {
	case <-ctx.Done():
		log.Printf("CAS API shutdown signal received")
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("CAS API server error: %v", err)
			exitCode = 1
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("CAS API graceful shutdown failed: %v", err)
		_ = srv.Close()
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName  = "zbproxy_session"
	defaultSessionTTL  = 12 * time.Hour
	rememberSessionTTL = 7 * 24 * time.Hour
	maxActiveSessions  = 64
	loginRateWindow    = 5 * time.Minute
	loginRateLimit     = 12
	maxRateEntries     = 1024
)

type authSession struct {
	username  string
	createdAt time.Time
	expiresAt time.Time
}

type authManager struct {
	enabled      bool
	username     string
	usernameHash [32]byte
	passwordHash [32]byte

	mu       sync.Mutex
	sessions map[string]authSession
	failures map[string][]time.Time
	now      func() time.Time
}

func newAuthManager(username, password string) *authManager {
	return &authManager{
		enabled:      password != "",
		username:     username,
		usernameHash: sha256.Sum256([]byte(username)),
		passwordHash: sha256.Sum256([]byte(password)),
		sessions:     make(map[string]authSession),
		failures:     make(map[string][]time.Time),
		now:          time.Now,
	}
}

func (a *authManager) verifyCredentials(username, password string) bool {
	if !a.enabled {
		return true
	}
	uHash := sha256.Sum256([]byte(username))
	pHash := sha256.Sum256([]byte(password))
	userOK := subtle.ConstantTimeCompare(uHash[:], a.usernameHash[:]) == 1
	passOK := subtle.ConstantTimeCompare(pHash[:], a.passwordHash[:]) == 1
	return userOK && passOK
}

func (a *authManager) authenticate(r *http.Request) bool {
	if !a.enabled {
		return true
	}
	if a.hasValidSession(r) {
		return true
	}
	if user, pass, ok := r.BasicAuth(); ok {
		return a.verifyCredentials(user, pass)
	}
	return false
}

func (a *authManager) hasValidSession(r *http.Request) bool {
	if !a.enabled {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return false
	}
	if !a.now().Before(s.expiresAt) {
		delete(a.sessions, c.Value)
		return false
	}
	return true
}

func (a *authManager) createSession(remember bool) (string, time.Duration, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", 0, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	ttl := defaultSessionTTL
	if remember {
		ttl = rememberSessionTTL
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for k, s := range a.sessions {
		if !now.Before(s.expiresAt) {
			delete(a.sessions, k)
		}
	}
	for len(a.sessions) >= maxActiveSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, s := range a.sessions {
			if oldestKey == "" || s.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = s.createdAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(a.sessions, oldestKey)
	}
	a.sessions[token] = authSession{
		username:  a.username,
		createdAt: now,
		expiresAt: now.Add(ttl),
	}
	return token, ttl, nil
}

func (a *authManager) revokeSession(r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, c.Value)
	a.mu.Unlock()
}

func (a *authManager) retryAfter(key string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	cutoff := now.Add(-loginRateWindow)
	entries := a.pruneFailuresLocked(key, cutoff)
	if len(entries) < loginRateLimit {
		return 0
	}
	wait := entries[0].Add(loginRateWindow).Sub(now)
	if wait < time.Second {
		return time.Second
	}
	return wait
}

func (a *authManager) recordFailure(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	cutoff := now.Add(-loginRateWindow)
	entries := append(a.pruneFailuresLocked(key, cutoff), now)
	if _, exists := a.failures[key]; !exists && len(a.failures) >= maxRateEntries {
		for k := range a.failures {
			a.pruneFailuresLocked(k, cutoff)
		}
		for len(a.failures) >= maxRateEntries {
			for k := range a.failures {
				delete(a.failures, k)
				break
			}
		}
	}
	a.failures[key] = entries
}

func (a *authManager) clearFailures(key string) {
	a.mu.Lock()
	delete(a.failures, key)
	a.mu.Unlock()
}

func (a *authManager) pruneFailuresLocked(key string, cutoff time.Time) []time.Time {
	entries := a.failures[key]
	if len(entries) == 0 {
		return nil
	}
	keep := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) == 0 {
		delete(a.failures, key)
		return nil
	}
	a.failures[key] = keep
	return keep
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, remember bool, ttl time.Duration) {
	cookie := &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	}
	if remember {
		cookie.MaxAge = int(ttl / time.Second)
	}
	http.SetCookie(w, cookie)
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if i := strings.IndexByte(proto, ','); i >= 0 {
		proto = proto[:i]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

func clientRateKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIAndAccessProtection(t *testing.T) {
	s := openTestStore(t)
	server, err := NewServer("127.0.0.1:8080", "admin", "test-password", s)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, auth, header bool, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
		if auth {
			r.SetBasicAuth("admin", "test-password")
		}
		if header {
			r.Header.Set("X-ZBProxy-Admin", "1")
		}
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/api/whitelist", "", false, false, ""); w.Code != 401 {
		t.Fatalf("unauthenticated: %d", w.Code)
	}
	if w := request("POST", "/api/players", `{"names":["Steve"]}`, true, false, ""); w.Code != 403 {
		t.Fatalf("missing CSRF header: %d", w.Code)
	}
	if w := request("POST", "/api/players", `{"names":["Steve"]}`, true, true, "https://other.example"); w.Code != 403 {
		t.Fatalf("cross-origin: %d", w.Code)
	}
	if w := request("POST", "/api/players", `{"names":["Steve","Alex"]}`, true, true, ""); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "/api/whitelist", `{"names":["Steve","Visitor"]}`, true, true, ""); w.Code != 400 {
		t.Fatalf("unregistered whitelist add: %d", w.Code)
	}
	if s.List("", 1).Total != 0 {
		t.Fatal("registration automatically added whitelist members")
	}
	if w := request("POST", "/api/whitelist", `{"names":["Steve","Alex"]}`, true, true, ""); w.Code != 200 {
		t.Fatalf("whitelist add: %d", w.Code)
	}
	if w := request("PUT", "/api/whitelist", `{"enabled":true}`, true, true, ""); w.Code != 200 {
		t.Fatalf("toggle: %d", w.Code)
	}
	if s.AllowPlayer("Visitor") || !s.AllowPlayer("STEVE") {
		t.Fatal("HTTP update did not affect login policy")
	}
	w := request("GET", "/api/whitelist?q=ste", "", true, false, "")
	var page Page
	if err = json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Matched != 1 || page.Players[0] != "Steve" {
		t.Fatalf("search: %s %v", w.Body.String(), err)
	}
	if w := request("DELETE", "/api/players", `{"names":["Steve"]}`, true, true, ""); w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
	if s.AllowPlayer("Steve") {
		t.Fatal("HTTP deletion not applied")
	}
	if w := request("POST", "/api/players", `{"names":["<script>"]}`, true, true, ""); w.Code != 400 {
		t.Fatalf("invalid name: %d", w.Code)
	}
	if w := request("POST", "/api/players", `{"names":["Alex"]}{}`, true, true, ""); w.Code != 400 {
		t.Fatalf("trailing JSON: %d", w.Code)
	}
	for _, path := range []string{"/", "/app.css", "/app.js"} {
		w := request("GET", path, "", true, false, "")
		if w.Code != 200 || w.Header().Get("ETag") == "" {
			t.Fatalf("asset %s: %d", path, w.Code)
		}
	}
	if _, err = NewServer("0.0.0.0:8080", "admin", "", s); err == nil {
		t.Fatal("public listener accepted empty password")
	}
	local, _ := NewServer("127.0.0.1:8080", "admin", "", s)
	r := httptest.NewRequest("GET", "http://attacker.example:8080/api/whitelist", nil)
	w = httptest.NewRecorder()
	local.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("loopback listener accepted untrusted Host")
	}
}

func TestCustomUsername(t *testing.T) {
	s := openTestStore(t)
	server, err := NewServer("127.0.0.1:8080", "penguin", "test-password", s)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		user, password string
		status         int
	}{
		{"penguin", "test-password", http.StatusOK},
		{"admin", "test-password", http.StatusUnauthorized},
		{"penguin", "wrong-password", http.StatusUnauthorized},
	} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8080/api/whitelist", nil)
		r.SetBasicAuth(test.user, test.password)
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		if w.Code != test.status {
			t.Fatalf("username %q: got %d, want %d", test.user, w.Code, test.status)
		}
	}
	if _, err := NewServer("127.0.0.1:8080", "invalid:user", "password", s); err == nil {
		t.Fatal("accepted an invalid Basic Auth username")
	}
}

func TestWebLoginSessionFlowAndProtection(t *testing.T) {
	s := openTestStore(t)
	server, err := NewServer("127.0.0.1:8080", "penguin", "night-lantern-pass", s)
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated root redirects to custom /login without triggering Basic Auth popup.
	r := httptest.NewRequest("GET", "http://127.0.0.1:8080/", nil)
	w := httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/login" {
		t.Fatalf("root redirect: got %d -> %q", w.Code, w.Header().Get("Location"))
	}
	if w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("unexpected WWW-Authenticate header: %q", w.Header().Get("WWW-Authenticate"))
	}

	// Unauthenticated API returns 401 JSON without WWW-Authenticate.
	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/whitelist", nil)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("api unauthorized: code=%d www-auth=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Unauthenticated /api/auth reports auth_required without leaking username.
	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/auth", nil)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("auth status: %d", w.Code)
	}
	var authStatus map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &authStatus); err != nil {
		t.Fatal(err)
	}
	if authStatus["authenticated"] != false || authStatus["auth_required"] != true || authStatus["username"] != nil {
		t.Fatalf("unexpected unauthenticated /api/auth payload: %+v", authStatus)
	}

	// Public login page and assets are accessible without auth.
	for _, check := range []struct {
		path, wantType string
	}{
		{"/login", "text/html"},
		{"/login.css", "text/css"},
		{"/login.js", "text/javascript"},
		{"/theme.js", "text/javascript"},
		{"/bg-day.webp", "image/webp"},
		{"/bg-night.webp", "image/webp"},
		{"/icons.svg", "image/svg+xml"},
	} {
		r = httptest.NewRequest("GET", "http://127.0.0.1:8080"+check.path, nil)
		w = httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), check.wantType) {
			t.Fatalf("public asset %s: code=%d ct=%q", check.path, w.Code, w.Header().Get("Content-Type"))
		}
	}

	// Login requires CSRF header.
	r = httptest.NewRequest("POST", "http://127.0.0.1:8080/api/login", strings.NewReader(`{"username":"penguin","password":"night-lantern-pass"}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("login without CSRF header: %d", w.Code)
	}

	// Wrong password fails cleanly with 401 and no Basic Auth header.
	r = httptest.NewRequest("POST", "http://127.0.0.1:8080/api/login", strings.NewReader(`{"username":"penguin","password":"wrong"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-ZBProxy-Admin", "1")
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("wrong login: code=%d www-auth=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Valid login issues HttpOnly, SameSite=Lax, Secure (behind HTTPS proxy) session cookie.
	r = httptest.NewRequest("POST", "http://127.0.0.1:8080/api/login", strings.NewReader(`{"username":"penguin","password":"night-lantern-pass","remember":true}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-ZBProxy-Admin", "1")
	r.Header.Set("X-Forwarded-Proto", "https")
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("valid login: %d %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].MaxAge <= 0 {
		t.Fatalf("unexpected session cookie: %+v", cookies)
	}
	sessionCookie := cookies[0]

	// Authenticated session accesses /, /api/whitelist, /api/auth, and redirects /login -> /.
	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("authenticated root: %d", w.Code)
	}

	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/login", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/" {
		t.Fatalf("authenticated /login redirect: %d -> %q", w.Code, w.Header().Get("Location"))
	}

	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/auth", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	authStatus = nil
	if err := json.Unmarshal(w.Body.Bytes(), &authStatus); err != nil || authStatus["authenticated"] != true || authStatus["username"] != "penguin" {
		t.Fatalf("authenticated /api/auth: %s %v", w.Body.String(), err)
	}

	// Logout revokes session immediately.
	r = httptest.NewRequest("POST", "http://127.0.0.1:8080/api/logout", nil)
	r.Header.Set("X-ZBProxy-Admin", "1")
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("logout: %d", w.Code)
	}

	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/whitelist", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session still authorized: %d", w.Code)
	}

	// Rate limit kicks in after repeated login failures from the same remote IP.
	for i := 0; i < loginRateLimit; i++ {
		r = httptest.NewRequest("POST", "http://127.0.0.1:8080/api/login", strings.NewReader(`{"username":"penguin","password":"bad"}`))
		r.RemoteAddr = "198.51.100.7:12345"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-ZBProxy-Admin", "1")
		w = httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, w.Code)
		}
	}
	r = httptest.NewRequest("POST", "http://127.0.0.1:8080/api/login", strings.NewReader(`{"username":"penguin","password":"night-lantern-pass"}`))
	r.RemoteAddr = "198.51.100.7:54321"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-ZBProxy-Admin", "1")
	w = httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 after rate limit: code=%d retry=%q", w.Code, w.Header().Get("Retry-After"))
	}

	// Passwordless loopback skips /login.
	localNoAuth, err := NewServer("127.0.0.1:8080", "admin", "", s)
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1:8080/login", nil)
	w = httptest.NewRecorder()
	localNoAuth.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/" {
		t.Fatalf("passwordless /login: %d -> %q", w.Code, w.Header().Get("Location"))
	}
}

package admin

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/phuslu/log"
)

//go:embed static/*
var assets embed.FS

type asset struct {
	body              []byte
	etag, contentType string
}

// NewServer serves a buildless, embedded UI.
// An empty password is only allowed on a loopback listener.
func NewServer(address, username, password string, store *Store, accessLogger ...*log.Logger) (*http.Server, error) {
	return NewManagedServer(address, username, password, store, nil, accessLogger...)
}

func NewManagedServer(address, username, password string, store *Store, manager *NetworkManager, accessLogger ...*log.Logger) (*http.Server, error) {
	if username == "" {
		username = "admin"
	}
	if strings.ContainsAny(username, ":\r\n") {
		return nil, errors.New("Web.Username 不能包含冒号或换行")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	local := ip != nil && ip.IsLoopback()
	if !local && password == "" {
		return nil, errors.New("非本机管理地址必须设置 ZBProxy.json 的 Web.Password 或环境变量 ZBPROXY_ADMIN_PASSWORD")
	}
	static := make(map[string]asset)
	for _, name := range []string{"index.html", "app.css", "app.js", "network.js", "monitor.js", "icons.svg", "theme.js", "login.html", "login.css", "login.js", "bg-day.webp", "bg-night.webp"} {
		body, err := assets.ReadFile("static/" + name)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(body)
		static["/"+name] = asset{body, `"` + hex.EncodeToString(hash[:8]) + `"`, contentTypeForAsset(name)}
	}
	publicAssets := map[string]bool{
		"/login.css":     true,
		"/login.js":      true,
		"/theme.js":      true,
		"/bg-day.webp":   true,
		"/bg-night.webp": true,
		"/icons.svg":     true,
	}
	auth := newAuthManager(username, password)
	serveStatic := func(w http.ResponseWriter, r *http.Request, path, cacheControl string) {
		a, ok := static[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", a.contentType)
		w.Header().Set("Cache-Control", cacheControl)
		w.Header().Set("ETag", a.etag)
		http.ServeContent(w, r, path, time.Time{}, bytes.NewReader(a.body))
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if local {
			requestHost := r.Host
			if h, _, err := net.SplitHostPort(requestHost); err == nil {
				requestHost = h
			}
			hostIP := net.ParseIP(requestHost)
			if requestHost != "localhost" && (hostIP == nil || !hostIP.IsLoopback()) {
				http.Error(w, "Invalid host", http.StatusForbidden)
				return
			}
		}
		switch r.URL.Path {
		case "/api/auth":
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "请求方法不支持"})
				return
			}
			authenticated := auth.authenticate(r)
			payload := map[string]any{
				"authenticated": authenticated,
				"auth_required": auth.enabled,
			}
			if authenticated && auth.enabled {
				payload["username"] = auth.username
			}
			jsonResponse(w, http.StatusOK, payload)
			return
		case "/api/login":
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "请求方法不支持"})
				return
			}
			if !checkMutationOrigin(w, r) {
				return
			}
			if !auth.enabled {
				jsonResponse(w, http.StatusOK, map[string]any{"ok": true, "username": auth.username})
				return
			}
			var body struct {
				Username string `json:"username"`
				Password string `json:"password"`
				Remember bool   `json:"remember"`
			}
			if err := decode(w, r, &body); err != nil {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			key := clientRateKey(r)
			if wait := auth.retryAfter(key); wait > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
				jsonResponse(w, http.StatusTooManyRequests, map[string]string{"error": "登录尝试过于频繁，请稍后再试"})
				return
			}
			if !auth.verifyCredentials(body.Username, body.Password) {
				auth.recordFailure(key)
				jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "用户名或密码错误"})
				return
			}
			auth.clearFailures(key)
			token, ttl, err := auth.createSession(body.Remember)
			if err != nil {
				jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "创建登录会话失败，请稍后重试"})
				return
			}
			setSessionCookie(w, r, token, body.Remember, ttl)
			jsonResponse(w, http.StatusOK, map[string]any{"ok": true, "username": auth.username})
			return
		case "/api/logout":
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "请求方法不支持"})
				return
			}
			if !checkMutationOrigin(w, r) {
				return
			}
			auth.revokeSession(r)
			clearSessionCookie(w, r)
			jsonResponse(w, http.StatusOK, map[string]any{"ok": true})
			return
		case "/login":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !auth.enabled || auth.hasValidSession(r) {
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			serveStatic(w, r, "/login.html", "no-store")
			return
		case "/favicon.ico":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if publicAssets[r.URL.Path] {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			serveStatic(w, r, r.URL.Path, "private, no-cache")
			return
		}
		if auth.enabled && !auth.authenticate(r) {
			w.Header().Set("Cache-Control", "no-store")
			if strings.HasPrefix(r.URL.Path, "/api/") {
				jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "请先登录"})
				return
			}
			if (r.URL.Path == "/" || r.URL.Path == "/index.html") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			http.Error(w, "请先登录", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet {
				if !checkMutationOrigin(w, r) {
					return
				}
			}
			if manager != nil && r.URL.Path == "/api/sessions" {
				manager.serveSessions(w, r)
			} else if manager != nil && r.URL.Path == "/api/routes/random-bind" {
				manager.serveRandomBind(w, r, store)
			} else if manager != nil && (r.URL.Path == "/api/network" || r.URL.Path == "/api/probe") {
				manager.ServeHTTP(w, r)
			} else {
				serveAPI(w, r, store, manager)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		if path == "/login.html" {
			http.NotFound(w, r)
			return
		}
		serveStatic(w, r, path, "private, no-cache")
	})
	var finalHandler http.Handler = handler
	if len(accessLogger) > 0 && accessLogger[0] != nil {
		finalHandler = logRequests(handler, accessLogger[0])
	}
	return &http.Server{Addr: address, Handler: finalHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}

type responseStatus struct {
	http.ResponseWriter
	status int
}

func (w *responseStatus) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseStatus) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	if status >= 100 && status < 200 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseStatus) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func logRequests(next http.Handler, logger *log.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		response := &responseStatus{ResponseWriter: w}
		next.ServeHTTP(response, r)
		status := response.status
		if status == 0 {
			status = http.StatusOK
		}
		var entry *log.Entry
		switch {
		case status >= 500:
			entry = logger.Error()
		case status >= 400:
			entry = logger.Warn()
		default:
			entry = logger.Info()
		}
		entry.Str("method", r.Method).Str("path", r.URL.Path).
			Int("status", status).Str("remote", r.RemoteAddr).
			Int64("duration_us", time.Since(start).Microseconds()).Msg("Web request")
	})
}

func contentTypeForAsset(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".webp":
		return "image/webp"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	default:
		if t := mime.TypeByExtension(ext); t != "" {
			return t
		}
		return "application/octet-stream"
	}
}

func checkMutationOrigin(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host != r.Host {
			http.Error(w, "Invalid origin", http.StatusForbidden)
			return false
		}
	}
	if r.Header.Get("X-ZBProxy-Admin") != "1" {
		http.Error(w, "Invalid request", http.StatusForbidden)
		return false
	}
	return true
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func decode(w http.ResponseWriter, r *http.Request, value any) error {
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" {
		return errors.New("请求必须是 JSON")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return errors.New("请求内容无效或超过单次 1 MB 限制，请分批添加")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("请求内容无效")
	}
	return nil
}

func serveAPI(w http.ResponseWriter, r *http.Request, s *Store, manager *NetworkManager) {
	var enabled *bool
	var add, remove []string
	registry := r.URL.Path == "/api/players"
	switch {
	case (registry || r.URL.Path == "/api/whitelist") && r.Method == http.MethodGet:
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		q := r.URL.Query().Get("q")
		if registry {
			switch r.URL.Query().Get("prioritize") {
			case "whitelist":
				jsonResponse(w, http.StatusOK, s.ListPlayersForWhitelist(q, page))
			case "route":
				if manager != nil {
					exclude := -1
					if raw := r.URL.Query().Get("exclude_route"); raw != "" {
						if parsed, err := strconv.Atoi(raw); err == nil {
							exclude = parsed
						}
					}
					assigned := manager.AssignedPlayerKeys(exclude)
					jsonResponse(w, http.StatusOK, s.ListPlayersPrioritized(q, page, func(key string) bool { return assigned[key] }))
				} else {
					jsonResponse(w, http.StatusOK, s.ListPlayers(q, page))
				}
			default:
				jsonResponse(w, http.StatusOK, s.ListPlayers(q, page))
			}
		} else {
			jsonResponse(w, http.StatusOK, s.List(q, page))
		}
		return
	case r.URL.Path == "/api/whitelist" && r.Method == http.MethodPut:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if err := decode(w, r, &body); err != nil || body.Enabled == nil {
			jsonResponse(w, 400, map[string]string{"error": "请提供有效的白名单开关"})
			return
		}
		enabled = body.Enabled
	case (registry || r.URL.Path == "/api/whitelist") && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		var body struct {
			Names []string `json:"names"`
			All   bool     `json:"all"`
		}
		if err := decode(w, r, &body); err != nil {
			jsonResponse(w, 400, map[string]string{"error": err.Error()})
			return
		}
		if body.All {
			if !registry || r.Method != http.MethodDelete {
				jsonResponse(w, 400, map[string]string{"error": "当前操作不支持清空全部"})
				return
			}
			if len(body.Names) > 0 {
				jsonResponse(w, 400, map[string]string{"error": "不能同时指定玩家名和清空全部"})
				return
			}
			remove = s.AllRegisteredPlayers()
			if len(remove) == 0 {
				jsonResponse(w, http.StatusOK, map[string]any{"changed": 0})
				return
			}
		} else {
			if len(body.Names) == 0 {
				jsonResponse(w, 400, map[string]string{"error": "请输入至少一个玩家名"})
				return
			}
			if r.Method == http.MethodPost {
				add = body.Names
			} else {
				remove = body.Names
			}
		}
	default:
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "接口不存在或请求方法不支持"})
		return
	}
	var changed int
	var err error
	var cascade CascadeDeleteResult
	if registry {
		if len(remove) > 0 && manager != nil {
			for _, name := range remove {
				if !validName(name) {
					jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "玩家名 " + strconv.Quote(name) + " 无效：只允许 1–16 位英文字母、数字和下划线"})
					return
				}
			}
			cascade, err = manager.RemovePlayersCascade(remove)
			if err != nil {
				jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "清理关联玩家分流失败：" + err.Error()})
				return
			}
		}
		changed, err = s.UpdatePlayers(add, remove)
	} else {
		changed, err = s.Update(enabled, add, remove)
	}
	if err != nil {
		status := http.StatusInternalServerError
		var invalid *inputError
		if errors.As(err, &invalid) {
			status = http.StatusBadRequest
		}
		message := "保存失败，请检查白名单文件目录和写入权限"
		if status == http.StatusBadRequest {
			message = err.Error()
		}
		jsonResponse(w, status, map[string]string{"error": message})
		return
	}
	resp := map[string]any{"changed": changed}
	if cascade.RemovedRoutes > 0 {
		resp["removed_routes"] = cascade.RemovedRoutes
	}
	if cascade.UpdatedRoutes > 0 {
		resp["updated_routes"] = cascade.UpdatedRoutes
	}
	jsonResponse(w, http.StatusOK, resp)
}

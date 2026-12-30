package loguard

import (
	"github.com/felixge/httpsnoop"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// KnownExploitHeaders are headers that have historically carried real RCE
// exploits (ShellShock, ProxyLogon).
var KnownExploitHeaders = []string{"User-Agent", "Referer", "X-BEResource", "X-AnonResource-Backend"}

// forbiddenTrackHeaders is enforced in code, not just documented -- same
// protection as the Python/Node SDKs.
var forbiddenTrackHeaders = map[string]bool{
	"authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "x-auth-token": true, "proxy-authorization": true,
}

// MiddlewareOptions configures LoGuardMiddleware.
type MiddlewareOptions struct {
	TrackStatuses   map[int]bool
	TrackHeaders    []string
	TrustedProxies  []string
	SecurityCapture bool
	TrackAll        bool
	// Zero selects defaults. Invalid positive/negative limits panic during setup.
	MaxBodyBytes int
	MaxJSONDepth int
	// Optional: application user id and session id for entity analytics. Only keyed hashes are sent.
	GetUserID    func(*http.Request) string
	GetSessionID func(*http.Request) string
	// Cookies holding a server-side session id (default DefaultSessionCookies).
	SessionCookies []string
}

// GetRealIP walks forwarded addresses from the trusted peer toward the client.
func GetRealIP(r *http.Request, trustedProxies []string) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	trusted := func(ip string) bool {
		for _, entry := range trustedProxies {
			if entry == ip {
				return true
			}
			if _, network, e := net.ParseCIDR(entry); e == nil && network.Contains(net.ParseIP(ip)) {
				return true
			}
		}
		return false
	}
	if !trusted(peer) {
		return peer
	}
	raw := r.Header.Get("X-Forwarded-For")
	if raw == "" || len(raw) > 4096 {
		return peer
	}
	chain := strings.Split(raw, ",")
	if len(chain) > 64 {
		return peer
	}
	for _, hop := range chain {
		if net.ParseIP(strings.TrimSpace(hop)) == nil {
			return peer
		}
	}
	current := peer
	for i := len(chain) - 1; i >= 0; i-- {
		if !trusted(current) {
			break
		}
		current = strings.TrimSpace(chain[i])
	}
	return current
}

// Middleware observes consumed bodies and queues bounded HTTP telemetry.
func (m *Monitor) Middleware(opts MiddlewareOptions) func(http.Handler) http.Handler {
	if opts.MaxBodyBytes == 0 {
		opts.MaxBodyBytes = 32768
	}
	if opts.MaxJSONDepth == 0 {
		opts.MaxJSONDepth = 8
	}
	if opts.MaxBodyBytes < 1 || opts.MaxBodyBytes > 1048576 || opts.MaxJSONDepth < 1 || opts.MaxJSONDepth > 32 {
		panic("loguard: invalid HTTP capture limits")
	}
	statuses := map[int]bool{400: true, 401: true, 403: true, 404: true, 429: true, 500: true, 502: true, 503: true}
	if opts.TrackStatuses != nil {
		statuses = map[int]bool{}
		for code, on := range opts.TrackStatuses {
			statuses[code] = on
		}
	}
	proxies := append([]string(nil), opts.TrustedProxies...)
	var headers []string
	for _, h := range opts.TrackHeaders {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(headers) < 64 && !forbiddenTrackHeaders[h] {
			headers = append(headers, h)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started := time.Now()
			status := 200
			committed := false
			ip := GetRealIP(r, proxies)
			var body *observedBody
			if opts.SecurityCapture && supportsBody(r.Header.Get("Content-Type")) && r.Body != nil {
				original := r.Body
				body = &observedBody{ReadCloser: original, max: opts.MaxBodyBytes, expected: r.ContentLength, complete: r.Body == http.NoBody}
				r.Body = body
				defer func() { r.Body = original; body.raw = nil }()
			}
			commit := func() {
				if !committed {
					committed = true
					status = 200
				}
			}
			// Preserve the underlying writer's optional interfaces, including Flush/Hijack.
			wrapped := httpsnoop.Wrap(w, httpsnoop.Hooks{
				WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
					return func(code int) {
						if !committed && (code >= 200 || code == 101) {
							status = code
							committed = true
						}
						next(code)
					}
				},
				Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
					return func(p []byte) (int, error) { commit(); return next(p) }
				},
				Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc { return func() { commit(); next() } },
				ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
					return func(source io.Reader) (int64, error) { commit(); return next(source) }
				},
			})
			next.ServeHTTP(wrapped, r)
			if !opts.SecurityCapture && !opts.TrackAll && !statuses[status] {
				return
			}
			meta := map[string]any{"method": r.Method, "duration_ms": float64(time.Since(started).Microseconds()) / 1000}
			collected := map[string]string{}
			for _, h := range headers {
				if value := r.Header.Get(h); value != "" {
					collected[h] = truncateUTF8(value, 512)
				}
			}
			if len(collected) > 0 {
				meta["headers"] = collected
			}
			if opts.SecurityCapture {
				for key, value := range captureQuery(r.URL.RawQuery) {
					meta[key] = value
				}
				switch {
				case !supportsBody(r.Header.Get("Content-Type")):
					meta["body_unsupported_content_type"] = true
				case body == nil:
				case body.tooLarge:
					meta["body_too_large"] = true
				case !body.complete:
					meta["body_unavailable"] = true
				default:
					for key, value := range captureBody(body.raw, r.Header.Get("Content-Type"), opts.MaxBodyBytes, opts.MaxJSONDepth) {
						meta[key] = value
					}
				}
			}
			func() {
				defer func() { _ = recover() }() // context is optional, never break telemetry
				uid := ""
				if opts.GetUserID != nil {
					uid = opts.GetUserID(r)
				}
				sid := ""
				if opts.GetSessionID != nil {
					sid = opts.GetSessionID(r)
				}
				if sid == "" {
					names := opts.SessionCookies
					if names == nil {
						names = DefaultSessionCookies
					}
					sid = sessionFromCookies(r, names)
				}
				for k, v := range ContextMeta(m.apiKey, sid, uid) {
					meta[k] = v
				}
			}()
			eventType := "http_error"
			if opts.SecurityCapture {
				eventType = "http_request"
			}
			if status == 401 {
				eventType = "login_failed"
			}
			path := r.URL.Path
			if path == "" { // absolute-form target without a path: "GET http://host"
				path = "/"
			}
			m.enqueueHTTP(EventInput{Type: eventType, IP: ip, Path: path, StatusCode: status, Meta: meta})
		})
	}
}

package loguard

// Session / account context for LoGuard entity analytics.
//
// Raw values never leave the application: meta["ctx"] = "s=<hex>; a=<hex>", each value being
// HMAC-SHA256(key, "<kind>|<value>") truncated to 128 bits. The key is derived from the project API key
// (LOGUARD_CONTEXT_KEY overrides it). Identical to the Python, PHP and Node SDKs.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
)

// DefaultSessionCookies are server-side session cookies whose value is a stable session id.
var DefaultSessionCookies = []string{"sessionid", "PHPSESSID", "JSESSIONID", "connect.sid", "_session_id", "SESSION"}

const maxContextRaw = 4096

func contextKey(apiKey string) []byte {
	if explicit := strings.TrimSpace(os.Getenv("LOGUARD_CONTEXT_KEY")); explicit != "" {
		sum := sha256.Sum256([]byte("ctx|" + explicit))
		return sum[:]
	}
	if strings.TrimSpace(apiKey) == "" {
		return nil
	}
	sum := sha256.Sum256([]byte("lg-ctx-v1|" + apiKey))
	return sum[:]
}

func keyedHash(kind, value string, key []byte) string {
	if key == nil || value == "" || len(value) > maxContextRaw {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind + "|" + value))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// ContextMeta returns {"ctx": "s=..; a=.."} with keyed hashes, or nil.
func ContextMeta(apiKey, session, account string) map[string]any {
	key := contextKey(apiKey)
	var parts []string
	if s := keyedHash("s", session, key); s != "" {
		parts = append(parts, "s="+s)
	}
	if a := keyedHash("a", account, key); a != "" {
		parts = append(parts, "a="+a)
	}
	if len(parts) == 0 {
		return nil
	}
	return map[string]any{"ctx": strings.Join(parts, "; ")}
}

func sessionFromCookies(r *http.Request, names []string) string {
	for _, n := range names {
		if c, err := r.Cookie(n); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

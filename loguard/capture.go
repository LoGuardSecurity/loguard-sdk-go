package loguard

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

var forbiddenFields = []string{"password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "authorization", "cookie", "session", "csrf", "xsrf", "private_key", "ssn", "card_number", "card_num", "cvv", "cvc", "credit_card", "pin", "otp"}

func forbiddenField(name string) bool {
	for _, part := range forbiddenFields {
		if strings.Contains(strings.ToLower(name), part) {
			return true
		}
	}
	return false
}
func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return strings.ToValidUTF8(value, "")
	}
	value = value[:maxBytes]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}
func sanitizeFields(value any, budget *int) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if *budget <= 0 {
				break
			}
			*budget -= 1
			if !forbiddenField(key) {
				out[truncateUTF8(key, 4096)] = sanitizeFields(v[key], budget)
			}
		}
		return out
	case []any:
		out := []any{}
		for _, child := range v {
			if *budget <= 0 {
				break
			}
			*budget -= 1
			out = append(out, sanitizeFields(child, budget))
		}
		return out
	case string:
		return truncateUTF8(v, 4096)
	default:
		return value
	}
}
func exceedsDepth(value any, depth int) bool {
	switch v := value.(type) {
	case map[string]any:
		if depth <= 0 {
			return true
		}
		for _, child := range v {
			if exceedsDepth(child, depth-1) {
				return true
			}
		}
	case []any:
		if depth <= 0 {
			return true
		}
		for _, child := range v {
			if exceedsDepth(child, depth-1) {
				return true
			}
		}
	}
	return false
}
func capturePairs(raw string) map[string]any {
	out := map[string]any{}
	for i, part := range strings.SplitN(raw, "&", 65) {
		if i >= 64 {
			break
		}
		key, value, _ := strings.Cut(part, "=")
		k, e1 := url.QueryUnescape(key)
		v, e2 := url.QueryUnescape(value)
		if e1 == nil && e2 == nil && k != "" && !forbiddenField(k) {
			out[truncateUTF8(k, 4096)] = truncateUTF8(v, 4096)
		}
	}
	return out
}
func captureQuery(raw string) map[string]any {
	if len(raw) > 32768 {
		return map[string]any{"query_too_large": true}
	}
	fields := capturePairs(raw)
	if len(fields) > 0 {
		return map[string]any{"query": fields}
	}
	return map[string]any{}
}
func supportsBody(contentType string) bool {
	media := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	return media == "application/json" || media == "application/x-www-form-urlencoded" || (strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"))
}
func captureBody(raw []byte, contentType string, maxBytes, maxDepth int) map[string]any {
	if !supportsBody(contentType) {
		return map[string]any{"body_unsupported_content_type": true}
	}
	if len(raw) > maxBytes {
		return map[string]any{"body_too_large": true}
	}
	if len(raw) == 0 {
		return map[string]any{}
	}
	if !utf8.Valid(raw) {
		return map[string]any{"body_parse_error": true}
	}
	trimmed := bytes.TrimSpace(raw)
	var value any
	if strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])) == "application/x-www-form-urlencoded" && len(trimmed) > 0 && trimmed[0] != '{' && trimmed[0] != '[' {
		value = capturePairs(string(raw))
	} else {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if decoder.Decode(&value) != nil {
			return map[string]any{"body_parse_error": true}
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return map[string]any{"body_parse_error": true}
		}
	}
	switch value.(type) {
	case map[string]any, []any:
	default:
		return map[string]any{"body_parse_error": true}
	}
	if exceedsDepth(value, maxDepth) {
		return map[string]any{"body_depth_exceeded": true}
	}
	budget := 64
	fields := sanitizeFields(value, &budget)
	switch result := fields.(type) {
	case map[string]any:
		if len(result) == 0 {
			return map[string]any{}
		}
	case []any:
		if len(result) == 0 {
			return map[string]any{}
		}
	}
	return map[string]any{"body": fields}
}

// observedBody copies only bytes consumed by the application, never draining it.
type observedBody struct {
	io.ReadCloser
	raw                []byte
	max                int
	expected, seen     int64
	complete, tooLarge bool
}

func (b *observedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.seen += int64(n)
	if !b.tooLarge {
		if len(b.raw)+n > b.max {
			b.raw = nil
			b.tooLarge = true
		} else {
			b.raw = append(b.raw, p[:n]...)
		}
	}
	if err == io.EOF || (b.expected >= 0 && b.seen == b.expected) {
		b.complete = true
	}
	return n, err
}

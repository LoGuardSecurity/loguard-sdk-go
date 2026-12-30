package loguard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCapturePolicy(t *testing.T) {
	meta := captureBody([]byte(`{"q":"test","password":"secret","nested":{"token":"secret","q":"ok"}}`), "application/json", 32768, 8)
	raw, _ := json.Marshal(meta)
	if strings.Contains(string(raw), "secret") || !strings.Contains(string(raw), "test") {
		t.Fatal(string(raw))
	}
	for _, v := range []struct {
		raw, media, reason string
		max, depth         int
	}{
		{"{", "application/json", "body_parse_error", 32768, 8},
		{"123456", "application/json", "body_too_large", 4, 8},
		{"file", "multipart/form-data", "body_unsupported_content_type", 32768, 8},
		{`{"a":{"b":{}}}`, "application/json", "body_depth_exceeded", 32768, 2},
	} {
		if captureBody([]byte(v.raw), v.media, v.max, v.depth)[v.reason] != true {
			t.Fatal(v.reason)
		}
	}
	if truncateUTF8("éé", 3) != "é" {
		t.Fatal("invalid UTF-8 boundary")
	}
	if captureQuery("q=one&q=two&token=secret")["query"].(map[string]any)["q"] != "two" {
		t.Fatal("duplicate query policy")
	}
}
func TestMiddlewareCaptureAndDelivery(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		received <- string(raw)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()
	monitor, err := NewMonitor(InitOptions{APIKey: "test", BaseURL: server.URL, AllowInsecureTransport: true, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"q":"test","password":"secret"}`
	req := httptest.NewRequest("POST", "http://test/search?q=test&token=secret", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	writer := httptest.NewRecorder()
	monitor.Middleware(MiddlewareOptions{SecurityCapture: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != body {
			t.Error("request changed")
		}
		if _, ok := w.(http.Flusher); !ok {
			t.Error("Flusher lost")
		}
		io.WriteString(w, "ok")
		w.WriteHeader(403)
	})).ServeHTTP(writer, req)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := monitor.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-received:
		if strings.Contains(raw, "secret") || !strings.Contains(raw, `"status_code":200`) {
			t.Fatal(raw)
		}
	case <-ctx.Done():
		t.Fatal("no delivery")
	}
	if writer.Code != 200 || writer.Body.String() != "ok" {
		t.Fatal("response changed")
	}
}
func TestObservedBodyBounds(t *testing.T) {
	body := &observedBody{ReadCloser: io.NopCloser(strings.NewReader("123456789")), max: 4, expected: -1}
	raw, err := io.ReadAll(body)
	if err != nil || string(raw) != "123456789" || !body.tooLarge || len(body.raw) != 0 {
		t.Fatal("oversize changed stream")
	}
	partial := &observedBody{ReadCloser: io.NopCloser(strings.NewReader("123456789")), max: 32, expected: -1}
	partial.Read(make([]byte, 2))
	if partial.complete {
		t.Fatal("partial marked complete")
	}
}
func TestProxyChain(t *testing.T) {
	req := httptest.NewRequest("GET", "http://test/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 192.0.2.1")
	if GetRealIP(req, []string{"10.0.0.0/8"}) != "192.0.2.1" {
		t.Fatal("spoofed prefix trusted")
	}
}
func TestCloseBeforeAdmission(t *testing.T) {
	m, _ := NewMonitor(InitOptions{APIKey: "test"})
	m.Close(context.Background())
	m.enqueueHTTP(EventInput{})
	if m.deliveryQueue != nil {
		t.Fatal("closed monitor started worker")
	}
}
func TestHTTPQueueBound(t *testing.T) {
	m, _ := NewMonitor(InitOptions{APIKey: "test"})
	m.deliveryQueue = make(chan EventInput, 2000)
	for i := 0; i < 3000; i++ {
		m.enqueueHTTP(EventInput{})
	}
	if len(m.deliveryQueue) != 2000 {
		t.Fatal("queue limit")
	}
	m.Close(context.Background())
}
func TestSharedCaptureConformance(t *testing.T) {
	raw, err := os.ReadFile("../contracts/http-capture-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name        string         `json:"name"`
			ContentType string         `json:"content_type"`
			Body        string         `json:"body"`
			Expected    map[string]any `json:"expected_meta"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors.Cases {
		actual := captureBody([]byte(v.Body), v.ContentType, 32768, 8)
		if !reflect.DeepEqual(actual, v.Expected) {
			t.Errorf("%s: got %#v, want %#v", v.Name, actual, v.Expected)
		}
	}
}

func TestHTTPQueueRetainsCaptureTimestamp(t *testing.T) {
	m, _ := NewMonitor(InitOptions{APIKey: "test"})
	m.deliveryQueue = make(chan EventInput, 1)
	m.enqueueHTTP(EventInput{})
	if (<-m.deliveryQueue).Timestamp.IsZero() {
		t.Fatal("capture timestamp deferred until delivery")
	}
	m.Close(context.Background())
}

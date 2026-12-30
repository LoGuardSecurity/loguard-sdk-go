package loguard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A request target without a path (absolute-form "GET http://host") must not discard the batch it lands in.
func TestEmptyPathDoesNotDropBatch(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct{ Events []Event }
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &p)
		mu.Lock()
		first := len(paths) == 0
		for _, e := range p.Events {
			paths = append(paths, e.Path)
		}
		mu.Unlock()
		if first {
			time.Sleep(300 * time.Millisecond) // let the next requests gather into one batch
		}
		fmt.Fprint(w, "{}")
	}))
	defer ingest.Close()
	m, err := NewMonitor(InitOptions{APIKey: "k", BaseURL: ingest.URL, AllowInsecureTransport: true})
	if err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(m.Middleware(MiddlewareOptions{SecurityCapture: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer app.Close()
	send := func(target string) {
		c, err := net.Dial("tcp", app.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", target)
		_, _ = io.ReadAll(c)
	}
	send("/warmup")
	time.Sleep(100 * time.Millisecond)
	send("/attack")
	send("http://x")
	send("/attack2")
	if err := m.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 4 {
		t.Fatalf("delivered %d of 4 events: %v", len(paths), paths)
	}
}

func TestSplitHTTPLimitsRequestSizeAndSkipsInvalid(t *testing.T) {
	m := &Monitor{}
	batch := []EventInput{{Type: "http_request", IP: "192.0.2.1", Path: "/", StatusCode: 999}}
	for i := 0; i < 50; i++ {
		batch = append(batch, EventInput{Type: "http_request", IP: "192.0.2.1", Path: "/", StatusCode: 200,
			Meta: map[string]any{"body": map[string]any{"a": strings.Repeat("x", 32000)}}})
	}
	total := 0
	for _, part := range m.splitHTTP(batch) {
		total += len(part)
		raw, _ := json.Marshal(part)
		if len(raw) > maxHTTPBatchBytes+64*1024 {
			t.Fatalf("part is %d bytes", len(raw))
		}
	}
	if total != 50 {
		t.Fatalf("kept %d of 50 valid events", total)
	}
}

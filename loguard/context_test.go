package loguard

import (
	"net/http/httptest"
	"testing"
)

func TestContextMatchesOtherSDKs(t *testing.T) {
	m := ContextMeta("lg_live_test_key", "raw-session-cookie-value", "42")
	want := "s=f9814f3acb2c30785818a29c7501e85c; a=9a08d1e7d7d8743576d7f20b39d0b325"
	if m["ctx"] != want {
		t.Fatalf("got %v want %s", m["ctx"], want)
	}
}

func TestContextNoKeyNoValue(t *testing.T) {
	if ContextMeta("", "sid", "1") != nil || ContextMeta("k", "", "") != nil {
		t.Fatal("expected nil")
	}
}

func TestSessionFromCookies(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", "a=1; JSESSIONID=abc")
	if got := sessionFromCookies(r, DefaultSessionCookies); got != "abc" {
		t.Fatalf("got %q", got)
	}
}

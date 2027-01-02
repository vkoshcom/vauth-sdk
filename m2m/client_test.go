package m2m

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestM2MClientBasicAuthOnlyAndValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "svc-a" || pass != "secret-a" {
			t.Errorf("expected Basic auth svc-a:secret-a, got ok=%v user=%q", ok, user)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		if r.PostForm.Get("client_id") != "" || r.PostForm.Get("client_secret") != "" {
			t.Errorf("RFC 6749 §2.3.1 forbids duplicating creds in form body alongside Basic auth")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-123", "expires_in": 300})
	}))
	defer srv.Close()

	c, err := NewClient(Config{TokenURL: srv.URL, ClientID: "svc-a", ClientSecret: "secret-a"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	tok, err := c.Token(context.Background())
	if err != nil || tok != "tok-123" {
		t.Fatalf("expected tok-123, got %q err=%v", tok, err)
	}

	// Nil Client guard on BearerTransport
	bt := &BearerTransport{}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := bt.RoundTrip(req); err == nil {
		t.Fatal("expected error when BearerTransport.Client is nil")
	}
}

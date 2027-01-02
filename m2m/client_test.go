package m2m

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

	// Nil receiver guard on Client.Token
	var nilClient *Client
	if _, err := nilClient.Token(context.Background()); err == nil {
		t.Fatal("expected error when Client receiver is nil")
	}
}

func TestM2MClientSingleflightCoalescesColdFetches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(60 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "shared-tok", "expires_in": 300})
	}))
	defer srv.Close()

	c, err := NewClient(Config{TokenURL: srv.URL, ClientID: "svc-sf", ClientSecret: "secret-sf"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	const callers = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	toks := make(chan string, callers)

	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			tok, err := c.Token(context.Background())
			if err != nil {
				errs <- err
				return
			}
			toks <- tok
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(toks)

	for err := range errs {
		t.Fatalf("unexpected Token error: %v", err)
	}
	count := 0
	for tok := range toks {
		count++
		if tok != "shared-tok" {
			t.Fatalf("got token %q, want shared-tok", tok)
		}
	}
	if count != callers {
		t.Fatalf("got %d tokens, want %d", count, callers)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream token endpoint hit %d times, want 1", got)
	}
}

func TestM2MClientWaiterHonorsContextCancel(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(entered)
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "leader-tok", "expires_in": 300})
	}))
	defer srv.Close()

	c, err := NewClient(Config{TokenURL: srv.URL, ClientID: "svc-ctx", ClientSecret: "secret-ctx"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	leaderDone := make(chan string, 1)
	go func() {
		tok, err := c.Token(context.Background())
		if err != nil {
			t.Errorf("leader Token error: %v", err)
			return
		}
		leaderDone <- tok
	}()

	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = c.Token(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter got err=%v, want context.DeadlineExceeded", err)
	}

	close(release)
	if got := <-leaderDone; got != "leader-tok" {
		t.Fatalf("leader got %q, want leader-tok", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}
}

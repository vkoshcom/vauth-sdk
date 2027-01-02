package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckDisposableDomain_SendsBearerToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(DomainCheckResult{Domain: "mailinator.com", Status: "blacklisted", InBlocklist: true})
	}))
	defer srv.Close()

	c := NewUserInfoClient(srv.URL, nil).WithBearerToken("admin-jwt")
	res, err := c.CheckDisposableDomain(context.Background(), "user@mailinator.com")
	if err != nil {
		t.Fatalf("CheckDisposableDomain failed: %v", err)
	}
	if gotAuth != "Bearer admin-jwt" {
		t.Fatalf("expected Bearer admin-jwt header, got %q", gotAuth)
	}
	if !res.InBlocklist {
		t.Fatalf("expected InBlocklist=true, got %+v", res)
	}
}

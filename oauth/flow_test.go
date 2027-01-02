package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFlow_LogoutSendsJSONAndTokenUsesBasicAuthOnly(t *testing.T) {
	var gotLogoutCT string
	var gotLogoutBody map[string]string
	var gotAuthHeader string
	var gotFormSecret string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v1/logout":
			gotLogoutCT = r.Header.Get("Content-Type")
			_ = json.NewDecoder(r.Body).Decode(&gotLogoutBody)
			w.WriteHeader(http.StatusOK)
		case "/oauth2/v1/token":
			gotAuthHeader = r.Header.Get("Authorization")
			_ = r.ParseForm()
			gotFormSecret = r.FormValue("client_secret")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 900})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	f, err := NewFlow(Config{
		BaseURL:      srv.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		RedirectURI:  "https://app.example/cb",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.Logout(context.Background(), "rt-123", LogoutGlobal); err != nil {
		t.Fatalf("Logout failed: %v", err)
	}
	if gotLogoutCT != "application/json" {
		t.Fatalf("expected application/json, got %q", gotLogoutCT)
	}
	if gotLogoutBody["refresh_token"] != "rt-123" || gotLogoutBody["logout_type"] != "global" {
		t.Fatalf("unexpected logout payload: %+v", gotLogoutBody)
	}

	if _, err := f.ExchangeCode(context.Background(), "code-1", "verifier-1"); err != nil {
		t.Fatalf("ExchangeCode failed: %v", err)
	}
	if gotAuthHeader == "" {
		t.Fatal("expected HTTP Basic Authorization header")
	}
	if gotFormSecret != "" {
		t.Fatalf("RFC 6749 violation: client_secret must not be duplicated in form body, got %q", gotFormSecret)
	}
}

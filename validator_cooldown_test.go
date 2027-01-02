package vauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestValidatorUnknownKidCooldownNotResetByHTTP200(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "kid": "known-1",
				"x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer srv.Close()

	v, err := NewValidator(Config{JWKSURL: srv.URL, CacheTTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	makeTok := func(kid string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "u1",
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	if _, err := v.Validate(context.Background(), makeTok("known-1")); err != nil {
		t.Fatalf("known kid failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 JWKS hit, got %d", hits.Load())
	}

	// First unknown kid triggers 1 refresh; HTTP 200 without that kid MUST NOT clear cooldown.
	_, _ = v.Validate(context.Background(), makeTok("forged-1"))
	_, _ = v.Validate(context.Background(), makeTok("forged-2"))
	_, _ = v.Validate(context.Background(), makeTok("forged-3"))

	if hits.Load() != 2 {
		t.Fatalf("expected unknown-kid cooldown to cap JWKS hits at 2, got %d", hits.Load())
	}
}

func TestClaimsIsExpiredNilExpFailsClosed(t *testing.T) {
	if !(&Claims{}).IsExpired() {
		t.Fatal("expected nil ExpiresAt to be treated as expired")
	}
	if !((*Claims)(nil)).IsExpired() {
		t.Fatal("expected nil Claims to be treated as expired")
	}
}

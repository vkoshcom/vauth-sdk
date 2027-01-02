package vauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// jwkKey represents a single key entry inside a JWK set JSON document.
type jwkKey struct {
	Kty string `json:"kty"` // "OKP"
	Crv string `json:"crv"` // "Ed25519"
	Kid string `json:"kid"`
	X   string `json:"x"` // base64url-encoded raw 32-byte public key
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

// Validator validates Ed25519 JWT tokens against VAuth's JWKS endpoint with local caching.
type Validator struct {
	cfg Config

	mu                    sync.RWMutex
	keyCache              map[string]ed25519.PublicKey // kid -> public key
	fetchedAt             time.Time
	refreshMu             sync.Mutex // serializes outbound JWKS fetches without blocking RLock reads (#232)
	lastUnknownKidAttempt time.Time
}

const (
	maxJWKSBytes          = 64 << 10
	unknownKidCooldown    = 15 * time.Second
)

// NewValidator initializes a new token validator.
func NewValidator(cfg Config) (*Validator, error) {
	cfg.SetDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &Validator{
		cfg:      cfg,
		keyCache: make(map[string]ed25519.PublicKey),
	}, nil
}

// Validate parses, cryptographically verifies, and extracts claims from a raw JWT string.
func (v *Validator) Validate(ctx context.Context, tokenString string) (*Claims, error) {
	if tokenString == "" {
		return nil, errors.New("vauth: token is empty")
	}

	// Single-pass parse and cryptographic verification (strict EdDSA + required exp, #232, #407).
	claims := &Claims{}
	parsedToken, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("vauth: unexpected signing algorithm: %v", t.Header["alg"])
		}
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("vauth: token header missing 'kid'")
		}
		pubKey, err := v.resolveKey(ctx, kid)
		if err != nil {
			return nil, fmt.Errorf("vauth: key resolution failed: %w", err)
		}
		return pubKey, nil
	}, jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithExpirationRequired())

	if err != nil || !parsedToken.Valid {
		return nil, fmt.Errorf("vauth: token verification failed: %w", err)
	}

	// 4. Validate Issuer if configured
	if v.cfg.Issuer != "" && claims.Issuer != v.cfg.Issuer {
		return nil, fmt.Errorf("vauth: issuer mismatch: got %q, expected %q", claims.Issuer, v.cfg.Issuer)
	}

	// 5. Validate Audience if configured
	if v.cfg.Audience != "" {
		audValid := false
		for _, a := range claims.Audience {
			if a == v.cfg.Audience {
				audValid = true
				break
			}
		}
		if !audValid {
			return nil, fmt.Errorf("vauth: audience mismatch: %v does not contain %q", claims.Audience, v.cfg.Audience)
		}
	}

	return claims, nil
}

// resolveKey finds the key in memory; if missing or cache expired, refreshes from remote JWKS.
func (v *Validator) resolveKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.RLock()
	key, found := v.keyCache[kid]
	stale := time.Since(v.fetchedAt) > v.cfg.CacheTTL
	v.mu.RUnlock()

	if found && !stale {
		return key, nil
	}

	// Serialize remote JWKS fetches without holding v.mu.Lock() across network I/O (#232).
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	v.mu.RLock()
	key, found = v.keyCache[kid]
	cachePopulated := len(v.keyCache) > 0
	stale = time.Since(v.fetchedAt) > v.cfg.CacheTTL
	lastUnknown := v.lastUnknownKidAttempt
	v.mu.RUnlock()

	if found && !stale {
		return key, nil
	}

	// Prevent unknown-kid DoS amplification against the JWKS endpoint without blocking
	// cold start or legitimate key rotation right after a routine TTL refresh (#232).
	if !found && cachePopulated && !lastUnknown.IsZero() && time.Since(lastUnknown) < unknownKidCooldown {
		return nil, fmt.Errorf("key id %q not found in JWKS", kid)
	}
	isRoutineRefresh := found
	if !found && cachePopulated {
		v.mu.Lock()
		v.lastUnknownKidAttempt = time.Now()
		v.mu.Unlock()
	}

	if err := v.refreshJWKS(ctx, kid, isRoutineRefresh); err != nil {
		if found {
			return key, nil
		}
		return nil, err
	}

	v.mu.RLock()
	key, found = v.keyCache[kid]
	v.mu.RUnlock()
	if !found {
		return nil, fmt.Errorf("key id %q not found in JWKS", kid)
	}

	return key, nil
}

// refreshJWKS fetches the latest keys from the remote JWKS URL.
// It only clears lastUnknownKidAttempt on a routine TTL refresh or when the requested
// unknown kid actually appears in the refreshed JWKS (preserves DoS cooldown).
func (v *Validator) refreshJWKS(ctx context.Context, requestedKid string, isRoutineRefresh bool) error {
	// Detach from caller cancellation so one dropped request cannot abort a shared refresh (#407).
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return fmt.Errorf("failed to build JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("JWKS request returned status %d: %s", resp.StatusCode, string(body))
	}

	var jwks jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&jwks); err != nil {
		return fmt.Errorf("failed to parse JWKS JSON: %w", err)
	}

	newCache := make(map[string]ed25519.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" || k.X == "" {
			continue
		}
		rawPub, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			continue
		}
		if len(rawPub) != ed25519.PublicKeySize {
			continue
		}
		newCache[k.Kid] = ed25519.PublicKey(rawPub)
	}
	if len(newCache) == 0 {
		return errors.New("JWKS response contained no valid Ed25519 keys")
	}

	v.mu.Lock()
	v.keyCache = newCache
	v.fetchedAt = time.Now()
	if isRoutineRefresh {
		v.lastUnknownKidAttempt = time.Time{}
	} else if _, ok := newCache[requestedKid]; ok {
		v.lastUnknownKidAttempt = time.Time{}
	}
	v.mu.Unlock()
	return nil
}

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vkoshcom/vauth"
)

func TestRequireAuthAndRoleHelpers(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("nil validator returns 500", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		RequireAuth(nil)(okHandler).ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("got %d want 500", w.Code)
		}
	})

	t.Run("missing bearer returns 401", func(t *testing.T) {
		val := &vauth.Validator{}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		RequireAuth(val)(okHandler).ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("got %d want 401", w.Code)
		}
	})

	t.Run("extractBearerToken case-insensitive", func(t *testing.T) {
		tok, ok := extractBearerToken("bearer abc.def.ghi")
		if !ok || tok != "abc.def.ghi" {
			t.Fatalf("got (%q, %v)", tok, ok)
		}
		if _, ok := extractBearerToken("Bearer    "); ok {
			t.Fatal("expected empty token rejected")
		}
	})

	t.Run("RequireRole and RequirePermission", func(t *testing.T) {
		claims := &vauth.Claims{Roles: []string{"editor"}, Permissions: []string{"docs:write"}}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(vauth.ContextWithClaims(req.Context(), claims))

		w1 := httptest.NewRecorder()
		RequireRole("editor")(okHandler).ServeHTTP(w1, req)
		if w1.Code != http.StatusOK {
			t.Fatalf("editor role got %d", w1.Code)
		}

		w2 := httptest.NewRecorder()
		RequireRole("admin")(okHandler).ServeHTTP(w2, req)
		if w2.Code != http.StatusForbidden {
			t.Fatalf("admin role got %d want 403", w2.Code)
		}

		w3 := httptest.NewRecorder()
		RequirePermission("docs:write")(okHandler).ServeHTTP(w3, req)
		if w3.Code != http.StatusOK {
			t.Fatalf("docs:write perm got %d", w3.Code)
		}
	})
}

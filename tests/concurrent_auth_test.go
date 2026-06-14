package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/vahiiiid/go-rest-api-boilerplate/internal/auth"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/config"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/db"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/server"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/user"
)

// setupConcurrentAuthTestRouter creates a full router with real SQLite DB + services
// for concurrent auth regression tests. Returns the router and *gorm.DB so
// tests can manipulate user state directly (disable users, change roles, etc.).
func setupConcurrentAuthTestRouter(t *testing.T) (*gin.Engine, *gorm.DB) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	testCfg := config.NewTestConfig()
	database, err := db.NewSQLiteDB(":memory:")
	require.NoError(t, err)

	createTestSchema(t, database)

	authService := auth.NewServiceWithRepo(&testCfg.JWT, database)
	userRepo := user.NewRepository(database)
	userService := user.NewService(userRepo)
	userHandler := user.NewHandler(userService, authService)

	router := server.SetupRouter(userHandler, authService, testCfg, database)
	return router, database
}

// newValidationAuthService creates a standalone auth service (no DB) for
// decoding and validating JWT tokens in tests.
func newValidationAuthService(t *testing.T) auth.Service {
	t.Helper()
	cfg := config.NewTestConfig()
	return auth.NewService(&cfg.JWT)
}

// --- Test helpers ---

// registerAndGetTokens registers a user and returns the token pair + user ID.
func registerAndGetTokens(t *testing.T, router *gin.Engine, email, name string) (accessToken, refreshToken string, userID float64) {
	t.Helper()

	body, _ := json.Marshal(map[string]string{
		"name":     name,
		"email":    email,
		"password": "password123",
	})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, "register failed: %s", w.Body.String())

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	data := resp["data"].(map[string]interface{})
	accessToken = data["access_token"].(string)
	refreshToken = data["refresh_token"].(string)
	userData := data["user"].(map[string]interface{})
	userID = userData["id"].(float64)
	return
}

// authenticatedRequest sends a request with a Bearer token.
func authenticatedRequest(t *testing.T, router *gin.Engine, method, path, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != nil {
		req, _ = http.NewRequest(method, path, bytes.NewBuffer(body))
	} else {
		req, _ = http.NewRequest(method, path, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// refreshAccessToken calls the refresh endpoint and returns the new token pair.
func refreshAccessToken(t *testing.T, router *gin.Engine, refreshToken string) (newAccess, newRefresh string, statusCode int) {
	t.Helper()

	body, _ := json.Marshal(map[string]string{
		"refresh_token": refreshToken,
	})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	statusCode = w.Code
	if w.Code == http.StatusOK {
		var resp map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		data := resp["data"].(map[string]interface{})
		newAccess = data["access_token"].(string)
		newRefresh = data["refresh_token"].(string)
	}
	return
}

// =============================================================================
// Regression Tests: Concurrent Auth State Inconsistency
//
// These tests document and guard against the following production symptoms:
//   - Same account refreshing from two places → tokens oscillate between valid/invalid
//   - Role change not reflected until refresh → stale permissions
//   - Disabled account's old tokens still work → security gap
//   - Auth errors lack request_id → impossible to trace request chains in logs
// =============================================================================

// TestConcurrentRefresh_ReuseDetection verifies that when two clients share
// the same refresh token and both attempt to refresh, the second attempt
// triggers reuse detection, revoking the entire token family.
//
// Symptom: "接口返回会在未登录和无权限之间来回跳"
func TestConcurrentRefresh_ReuseDetection(t *testing.T) {
	router, _ := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("concurrent-reuse-%d@test.com", 1)
	_, refreshToken, _ := registerAndGetTokens(t, router, email, "Concurrent User")

	// Client A refreshes → succeeds, gets new tokens
	newAccessA, newRefreshA, codeA := refreshAccessToken(t, router, refreshToken)
	assert.Equal(t, http.StatusOK, codeA, "Client A refresh should succeed")
	assert.NotEmpty(t, newAccessA)
	assert.NotEmpty(t, newRefreshA)

	// Client B refreshes with the SAME (now-consumed) old token → reuse detected
	_, _, codeB := refreshAccessToken(t, router, refreshToken)
	assert.Equal(t, http.StatusForbidden, codeB,
		"Client B refresh with consumed token should trigger reuse detection (403)")

	// Verify: Client A's new token is also revoked (entire family revoked)
	_, _, codeA2 := refreshAccessToken(t, router, newRefreshA)
	assert.Equal(t, http.StatusForbidden, codeA2,
		"Client A's new token should also be revoked after family-wide revocation")
}

// TestConcurrentRefresh_StaleTokenAfterRotation verifies that after one client
// rotates the refresh token, the other client's stale refresh token is rejected
// with a clear error (not a misleading "unauthorized").
//
// Symptom: "一边刚刷新登录态，另一边如果正好被改了角色"
func TestConcurrentRefresh_StaleTokenAfterRotation(t *testing.T) {
	router, _ := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("concurrent-stale-%d@test.com", 2)
	_, refreshToken, _ := registerAndGetTokens(t, router, email, "Stale Token User")

	// Client A refreshes successfully
	_, _, codeA := refreshAccessToken(t, router, refreshToken)
	assert.Equal(t, http.StatusOK, codeA)

	// Client B tries the old refresh token → should get reuse detection (403)
	body, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code,
		"Stale refresh token after rotation should return 403 (reuse detected), not 401")

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	errInfo, ok := resp["error"].(map[string]interface{})
	require.True(t, ok, "Error response should contain error object")
	assert.Equal(t, "FORBIDDEN", errInfo["code"],
		"Error code should be FORBIDDEN for token reuse")
}

// TestRoleChange_ReflectedAfterRefresh verifies that after a user's roles
// are changed in the database, a token refresh produces a new access token
// with the updated roles.
//
// Symptom: "被改了角色... 偶尔旧凭证还会短暂可用"
func TestRoleChange_ReflectedAfterRefresh(t *testing.T) {
	router, testDB := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("role-change-%d@test.com", 3)
	accessToken, refreshToken, _ := registerAndGetTokens(t, router, email, "Role Change User")

	// Assign admin role directly in DB (simulating admin panel change)
	err := testDB.Exec(
		"INSERT INTO user_roles (user_id, role_id, assigned_at) SELECT u.id, r.id, datetime('now') FROM users u, roles r WHERE u.email = ? AND r.name = 'admin'",
		email,
	).Error
	require.NoError(t, err)

	// Old access token still has "user" role only (JWT claims are frozen at issue time)
	authService := newValidationAuthService(t)
	oldClaims, err := authService.ValidateToken(accessToken)
	require.NoError(t, err)
	assert.Equal(t, []string{"user"}, oldClaims.Roles,
		"Old JWT should retain original roles (snapshot at issue time)")

	// After refresh, new access token should reflect the new roles from DB
	newAccess, _, code := refreshAccessToken(t, router, refreshToken)
	assert.Equal(t, http.StatusOK, code, "Refresh should succeed")

	newClaims, err := authService.ValidateToken(newAccess)
	require.NoError(t, err)
	assert.Contains(t, newClaims.Roles, "admin",
		"New JWT after refresh should contain the newly assigned admin role")
	assert.Contains(t, newClaims.Roles, "user",
		"New JWT should still contain the original user role")
}

// TestRoleChange_OldJWTRetainsStaleRoles documents that an existing JWT
// retains its original role claims even after roles are changed in DB.
// This is inherent to stateless JWT design; the test guards against
// accidental "fixes" that might break this expected behavior.
func TestRoleChange_OldJWTRetainsStaleRoles(t *testing.T) {
	router, testDB := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("stale-roles-%d@test.com", 4)
	accessToken, _, _ := registerAndGetTokens(t, router, email, "Stale Roles User")

	// Assign admin role
	testDB.Exec(
		"INSERT INTO user_roles (user_id, role_id, assigned_at) SELECT u.id, r.id, datetime('now') FROM users u, roles r WHERE u.email = ? AND r.name = 'admin'",
		email,
	)

	// Old token does NOT have admin role
	authService := newValidationAuthService(t)
	claims, err := authService.ValidateToken(accessToken)
	require.NoError(t, err)
	assert.NotContains(t, claims.Roles, "admin",
		"Old JWT should NOT contain admin role that was assigned after token issuance")
}

// TestRoleRemoval_AdminLosesAccessAfterRefresh verifies that when an admin's
// role is removed, the old token still grants admin access but a refreshed
// token correctly denies it.
//
// Symptom: "旧凭证还会短暂可用"
func TestRoleRemoval_AdminLosesAccessAfterRefresh(t *testing.T) {
	router, testDB := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("admin-removal-%d@test.com", 5)
	_, refreshToken, _ := registerAndGetTokens(t, router, email, "Admin Removal User")

	// Grant admin role
	err := testDB.Exec(
		"INSERT INTO user_roles (user_id, role_id, assigned_at) SELECT u.id, r.id, datetime('now') FROM users u, roles r WHERE u.email = ? AND r.name = 'admin'",
		email,
	).Error
	require.NoError(t, err)

	// Refresh to get admin token
	adminAccess, adminRefresh, code := refreshAccessToken(t, router, refreshToken)
	require.Equal(t, http.StatusOK, code)

	// Verify admin access works
	w := authenticatedRequest(t, router, http.MethodGet, "/api/v1/admin/users", adminAccess, nil)
	assert.Equal(t, http.StatusOK, w.Code, "Admin endpoint should be accessible with admin token")

	// Remove admin role from DB
	err = testDB.Exec(
		"DELETE FROM user_roles WHERE user_id = (SELECT id FROM users WHERE email = ?) AND role_id = (SELECT id FROM roles WHERE name = 'admin')",
		email,
	).Error
	require.NoError(t, err)

	// Old admin token still works (JWT is stateless)
	w2 := authenticatedRequest(t, router, http.MethodGet, "/api/v1/admin/users", adminAccess, nil)
	assert.Equal(t, http.StatusOK, w2.Code,
		"Old admin JWT should still grant access until expiry (stateless design)")

	// After refresh, new token should NOT have admin role
	newAccess, _, code2 := refreshAccessToken(t, router, adminRefresh)
	require.Equal(t, http.StatusOK, code2, "Refresh should succeed even after role removal")

	// New token should be denied access to admin endpoints
	w3 := authenticatedRequest(t, router, http.MethodGet, "/api/v1/admin/users", newAccess, nil)
	assert.Equal(t, http.StatusForbidden, w3.Code,
		"After role removal and refresh, admin endpoint should return 403")
}

// TestDisabledUser_RefreshRejected verifies that a disabled user cannot
// refresh their tokens, receiving a clear 401 error (not a 500).
//
// Symptom: "被停用... 接口返回会在未登录和无权限之间来回跳"
func TestDisabledUser_RefreshRejected(t *testing.T) {
	router, testDB := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("disabled-%d@test.com", 6)
	_, refreshToken, _ := registerAndGetTokens(t, router, email, "Disabled User")

	// Disable user in DB
	err := testDB.Exec("UPDATE users SET is_active = FALSE WHERE email = ?", email).Error
	require.NoError(t, err)

	// Attempt refresh → should fail with 401
	_, _, code := refreshAccessToken(t, router, refreshToken)
	assert.Equal(t, http.StatusUnauthorized, code,
		"Disabled user refresh should return 401 Unauthorized (not 500)")
}

// TestDisabledUser_AccessTokenValidUntilExpiry documents that disabling a
// user does NOT immediately invalidate their existing access token.
// This is inherent to stateless JWT design.
func TestDisabledUser_AccessTokenValidUntilExpiry(t *testing.T) {
	router, testDB := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("disabled-access-%d@test.com", 7)
	accessToken, _, _ := registerAndGetTokens(t, router, email, "Disabled Access User")

	// Disable user in DB
	testDB.Exec("UPDATE users SET is_active = FALSE WHERE email = ?", email)

	// Existing access token still valid (stateless JWT, no server-side check)
	w := authenticatedRequest(t, router, http.MethodGet, "/api/v1/auth/me", accessToken, nil)
	assert.Equal(t, http.StatusOK, w.Code,
		"Disabled user's existing access token should remain valid until expiry (stateless JWT)")
}

// TestRevokeAllTokens_RefreshFails verifies that after all tokens are
// revoked for a user, refresh attempts fail with 401.
func TestRevokeAllTokens_RefreshFails(t *testing.T) {
	router, testDB := setupConcurrentAuthTestRouter(t)

	email := fmt.Sprintf("revoke-all-%d@test.com", 8)
	_, refreshToken, _ := registerAndGetTokens(t, router, email, "Revoke All User")

	// Revoke all tokens for this user directly in DB
	err := testDB.Exec(
		"UPDATE refresh_tokens SET revoked_at = datetime('now') WHERE user_id = (SELECT id FROM users WHERE email = ?)",
		email,
	).Error
	require.NoError(t, err)

	// Verify: refresh with revoked token fails
	_, _, code := refreshAccessToken(t, router, refreshToken)
	assert.Equal(t, http.StatusUnauthorized, code,
		"Refresh with revoked token should return 401")
}

// TestRequestID_InAuthErrorResponses verifies that all authentication error
// responses include the request ID, enabling log correlation.
//
// Symptom: "日志也很难把一次请求链路串起来"
func TestRequestID_InAuthErrorResponses(t *testing.T) {
	router, _ := setupConcurrentAuthTestRouter(t)

	tests := []struct {
		name       string
		authHeader string
	}{
		{"missing_auth_header", ""},
		{"invalid_bearer_format", "Basic dGVzdDp0ZXN0"},
		{"invalid_token", "Bearer definitely-not-a-valid-jwt-token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			customReqID := fmt.Sprintf("test-trace-%s", tt.name)
			req.Header.Set("X-Request-ID", customReqID)

			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusUnauthorized, w.Code)

			// Request ID should be in response header (set by Logger middleware)
			respReqID := w.Header().Get("X-Request-ID")
			assert.Equal(t, customReqID, respReqID,
				"Response X-Request-ID should match the one from the request (propagated by Logger)")

			// Diagnostic header should also be present
			authReason := w.Header().Get("X-Auth-Reason")
			assert.NotEmpty(t, authReason,
				"X-Auth-Reason diagnostic header should be present on auth failure")
		})
	}
}

// TestAuthReason_DiagnosticHeader verifies that each type of auth failure
// sets the correct X-Auth-Reason header for programmatic error differentiation.
func TestAuthReason_DiagnosticHeader(t *testing.T) {
	router, _ := setupConcurrentAuthTestRouter(t)

	tests := []struct {
		name           string
		authHeader     string
		expectedReason string
	}{
		{"missing_header", "", "missing_header"},
		{"invalid_format_no_bearer", "TokenOnly", "invalid_header_format"},
		{"invalid_format_basic", "Basic dGVzdDp0ZXN0", "invalid_header_format"},
		{"invalid_token", "Bearer not-a-jwt", "invalid_token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}

			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Equal(t, tt.expectedReason, w.Header().Get("X-Auth-Reason"),
				"X-Auth-Reason should match the expected failure reason")
		})
	}

	// Verify successful auth does NOT set X-Auth-Reason
	t.Run("no_auth_reason_on_success", func(t *testing.T) {
		email := fmt.Sprintf("reason-success-%d@test.com", 9)
		accessToken, _, _ := registerAndGetTokens(t, router, email, "Reason Test User")

		w := authenticatedRequest(t, router, http.MethodGet, "/api/v1/auth/me", accessToken, nil)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Empty(t, w.Header().Get("X-Auth-Reason"),
			"X-Auth-Reason should NOT be set on successful authentication")
	})
}

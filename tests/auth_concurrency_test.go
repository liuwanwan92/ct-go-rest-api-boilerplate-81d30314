package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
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

type testEnv struct {
	router      *gin.Engine
	db          *gorm.DB
	authService auth.Service
	userRepo    user.Repository
}

type httpResult struct {
	code int
	body map[string]interface{}
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)

	testCfg := config.NewTestConfig()
	database, err := db.NewSQLiteDB(":memory:")
	require.NoError(t, err)

	// Limit to 1 connection so all goroutines share the same in-memory DB
	sqlDB, err := database.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)

	createTestSchema(t, database)

	authService := auth.NewServiceWithRepo(&testCfg.JWT, database)
	userRepo := user.NewRepository(database)
	userService := user.NewService(userRepo)
	userHandler := user.NewHandler(userService, authService)
	router := server.SetupRouter(userHandler, authService, testCfg, database)

	return &testEnv{
		router:      router,
		db:          database,
		authService: authService,
		userRepo:    userRepo,
	}
}

func registerUser(t *testing.T, env *testEnv, name, email, password string) (accessToken, refreshToken string, userID uint) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{
		"name": name, "email": email, "password": password,
	})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "register failed: %s", w.Body.String())

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data := resp["data"].(map[string]interface{})
	userData := data["user"].(map[string]interface{})
	return data["access_token"].(string),
		data["refresh_token"].(string),
		uint(userData["id"].(float64))
}

func loginUser(t *testing.T, env *testEnv, email, password string) (accessToken, refreshToken string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"email": email, "password": password})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "login failed: %s", w.Body.String())

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data := resp["data"].(map[string]interface{})
	return data["access_token"].(string), data["refresh_token"].(string)
}

func doRefresh(env *testEnv, refreshToken string) httpResult {
	payload, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return httpResult{code: w.Code, body: body}
}

func doLogout(env *testEnv, accessToken, refreshToken string) httpResult {
	payload, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/logout", bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return httpResult{code: w.Code, body: body}
}

func doAuthGet(env *testEnv, path, accessToken string) httpResult {
	req, _ := http.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return httpResult{code: w.Code, body: body}
}

// Extracts access_token and refresh_token from a successful refresh response.
func extractTokens(t *testing.T, result httpResult) (accessToken, refreshToken string) {
	t.Helper()
	require.Equal(t, http.StatusOK, result.code)
	data := result.body["data"].(map[string]interface{})
	return data["access_token"].(string), data["refresh_token"].(string)
}

// --- Regression tests for concurrent auth state inconsistency ---

func TestConcurrentAuth_RefreshPicksUpRoleChange(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	_, refreshToken, userID := registerUser(t, env, "Alice", "alice@example.com", "password123")

	// Promote to admin directly in DB
	require.NoError(t, env.userRepo.AssignRole(ctx, userID, "admin"))

	// Refresh should produce a JWT that reflects the new "admin" role
	r1 := doRefresh(env, refreshToken)
	newAccess, newRefresh := extractTokens(t, r1)

	claims, err := env.authService.ValidateToken(newAccess)
	require.NoError(t, err)
	assert.Contains(t, claims.Roles, "admin", "refreshed token should contain newly assigned admin role")

	// Now remove admin role
	require.NoError(t, env.userRepo.RemoveRole(ctx, userID, "admin"))

	// Refresh again — new JWT should no longer have "admin"
	r2 := doRefresh(env, newRefresh)
	finalAccess, _ := extractTokens(t, r2)

	claims2, err := env.authService.ValidateToken(finalAccess)
	require.NoError(t, err)
	assert.NotContains(t, claims2.Roles, "admin", "refreshed token should not contain removed admin role")
	assert.Contains(t, claims2.Roles, "user", "refreshed token should still contain base user role")
}

func TestConcurrentAuth_RefreshBlockedAfterSoftDelete(t *testing.T) {
	env := setupTestEnv(t)

	_, refreshToken, userID := registerUser(t, env, "Bob", "bob@example.com", "password123")

	// Soft-delete user
	require.NoError(t, env.db.Delete(&user.User{}, userID).Error)

	// Refresh should fail — user no longer active
	result := doRefresh(env, refreshToken)
	assert.Equal(t, http.StatusUnauthorized, result.code,
		"refresh for soft-deleted user should return 401, not 500")
}

func TestConcurrentAuth_DualRefreshSameToken(t *testing.T) {
	env := setupTestEnv(t)

	_, refreshToken, _ := registerUser(t, env, "Carol", "carol@example.com", "password123")

	results := make([]httpResult, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func(idx int) {
			defer wg.Done()
			results[idx] = doRefresh(env, refreshToken)
		}(i)
	}
	wg.Wait()

	successCount := 0
	for i, r := range results {
		if r.code == http.StatusOK {
			successCount++
		}
		assert.NotEqual(t, http.StatusInternalServerError, r.code,
			"goroutine %d got 500 — concurrent refresh must never return internal error", i)
	}
	assert.LessOrEqual(t, successCount, 1,
		"at most one concurrent refresh should succeed")
}

func TestConcurrentAuth_StaleJWTAfterRoleRemoval(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	_, _, userID := registerUser(t, env, "Dave", "dave@example.com", "password123")

	// Promote to admin, then re-login to get a JWT with "admin" baked in
	require.NoError(t, env.userRepo.AssignRole(ctx, userID, "admin"))
	adminToken, _ := loginUser(t, env, "dave@example.com", "password123")

	// Remove admin role in DB — simulates another admin session revoking access
	require.NoError(t, env.userRepo.RemoveRole(ctx, userID, "admin"))

	// The old JWT still contains "admin" in its claims, so RBAC passes.
	// This documents the staleness window inherent to JWT-embedded roles:
	// the user retains access until the token expires or is refreshed.
	result := doAuthGet(env, "/api/v1/admin/users", adminToken)
	assert.Equal(t, http.StatusOK, result.code,
		"stale JWT with embedded admin role still passes RBAC — expected staleness window")

	// Verify that a fresh login reflects the actual (non-admin) state
	freshToken, _ := loginUser(t, env, "dave@example.com", "password123")
	result2 := doAuthGet(env, "/api/v1/admin/users", freshToken)
	assert.Equal(t, http.StatusForbidden, result2.code,
		"fresh JWT after role removal should be denied by RBAC")
}

func TestConcurrentAuth_StaleJWTAfterSoftDelete(t *testing.T) {
	env := setupTestEnv(t)

	accessToken, _, userID := registerUser(t, env, "Eve", "eve@example.com", "password123")

	// Soft-delete user — simulates admin deactivating the account
	require.NoError(t, env.db.Delete(&user.User{}, userID).Error)

	// Old JWT is still cryptographically valid — auth middleware passes.
	// But /me queries the DB and gets "not found" for the soft-deleted user.
	result := doAuthGet(env, "/api/v1/auth/me", accessToken)
	assert.Equal(t, http.StatusNotFound, result.code,
		"soft-deleted user's /me should return 404")
}

func TestConcurrentAuth_RefreshRacingWithRoleChange(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	_, refreshToken, userID := registerUser(t, env, "Frank", "frank@example.com", "password123")

	var wg sync.WaitGroup
	var refreshResult httpResult
	var roleErr error

	wg.Add(2)
	go func() {
		defer wg.Done()
		roleErr = env.userRepo.AssignRole(ctx, userID, "admin")
	}()
	go func() {
		defer wg.Done()
		refreshResult = doRefresh(env, refreshToken)
	}()
	wg.Wait()

	require.NoError(t, roleErr)
	require.Equal(t, http.StatusOK, refreshResult.code,
		"refresh during role change should succeed")

	// The refreshed token might have either old or new roles depending on timing.
	// But a SECOND refresh must definitely reflect the current DB state.
	_, newRefresh := extractTokens(t, refreshResult)
	r2 := doRefresh(env, newRefresh)
	secondAccess, _ := extractTokens(t, r2)

	claims, err := env.authService.ValidateToken(secondAccess)
	require.NoError(t, err)
	assert.Contains(t, claims.Roles, "admin",
		"second refresh after role change must reflect current admin role")
}

func TestConcurrentAuth_LogoutRacingWithRefresh(t *testing.T) {
	env := setupTestEnv(t)

	accessToken, refreshToken, _ := registerUser(t, env, "Grace", "grace@example.com", "password123")

	var logoutResult, refreshResult httpResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		logoutResult = doLogout(env, accessToken, refreshToken)
	}()
	go func() {
		defer wg.Done()
		refreshResult = doRefresh(env, refreshToken)
	}()
	wg.Wait()

	// Regardless of ordering, neither should return 500
	assert.NotEqual(t, http.StatusInternalServerError, logoutResult.code,
		"logout during concurrent refresh must not return 500")
	assert.NotEqual(t, http.StatusInternalServerError, refreshResult.code,
		"refresh during concurrent logout must not return 500")

	if refreshResult.code == http.StatusOK {
		// Refresh won the race — the new refresh token may already be revoked
		// by the concurrent logout's RevokeTokenFamily, so a subsequent refresh
		// with the new token should fail cleanly.
		_, newRefresh := extractTokens(t, refreshResult)
		followUp := doRefresh(env, newRefresh)
		assert.NotEqual(t, http.StatusInternalServerError, followUp.code,
			"follow-up refresh after race should not return 500")
	}
}

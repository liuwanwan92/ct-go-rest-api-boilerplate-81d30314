package auth

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	// AuthorizationHeader is the header key for authorization
	AuthorizationHeader = "Authorization"
	// UserIDKey is the context key for user ID
	UserIDKey = "userID"
	// KeyUser is the context key for JWT claims
	KeyUser = "user"
)

// AuthMiddleware creates a middleware that validates JWT tokens
func AuthMiddleware(authService Service) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader(AuthorizationHeader)
		if authHeader == "" {
			setAuthDiagnosticHeaders(c, "missing_header")
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "authorization header required",
			})
			c.Abort()
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			setAuthDiagnosticHeaders(c, "invalid_header_format")
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "invalid authorization header format",
			})
			c.Abort()
			return
		}

		tokenString := parts[1]

		claims, err := authService.ValidateToken(tokenString)
		if err != nil {
			setAuthDiagnosticHeaders(c, "invalid_token")
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "invalid or expired token",
			})
			c.Abort()
			return
		}

		c.Set(KeyUser, claims)
		c.Next()
	}
}

// setAuthDiagnosticHeaders adds diagnostic headers to auth error responses
// to aid in troubleshooting without changing the response body format.
func setAuthDiagnosticHeaders(c *gin.Context, reason string) {
	if requestID, exists := c.Get("request_id"); exists {
		if rid, ok := requestID.(string); ok {
			c.Header("X-Request-ID", rid)
		}
	}
	c.Header("X-Auth-Reason", reason)
}

// GetUserIDFromContext extracts user ID from gin context
func GetUserIDFromContext(c *gin.Context) (uint, bool) {
	userID, exists := c.Get(UserIDKey)
	if !exists {
		return 0, false
	}

	id, ok := userID.(uint)
	return id, ok
}

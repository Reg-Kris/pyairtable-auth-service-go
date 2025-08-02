package middleware

import (
	"strings"

	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/services"
	"github.com/Reg-Kris/pyairtable-auth-service-go/pkg/jwt"
	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"
)

// AuthMiddleware handles JWT authentication
type AuthMiddleware struct {
	tokenManager *jwt.TokenManager
	logger       *zap.Logger
}

// NewAuthMiddleware creates a new auth middleware
func NewAuthMiddleware(tokenManager *jwt.TokenManager, logger *zap.Logger) *AuthMiddleware {
	return &AuthMiddleware{
		tokenManager: tokenManager,
		logger:       logger,
	}
}

// RequireAuth middleware validates JWT token and sets user context
func RequireAuth(permissionService *services.PermissionService) fiber.Handler {
	return func(c fiber.Ctx) error {
		// Get token from Authorization header
		authHeader := c.Get("Authorization")
		if authHeader == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":   "unauthorized",
				"message": "Authorization header is required",
			})
		}

		// Extract token
		token, err := jwt.ExtractTokenFromHeader(authHeader)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":   "unauthorized",
				"message": "Invalid authorization header format",
			})
		}

		// Create a temporary token manager for validation
		// In a real implementation, this would be injected properly
		tokenManager := jwt.NewTokenManager("your-secret", 0, 0, "issuer")
		
		// Validate token
		claims, err := tokenManager.ValidateToken(token)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":   "unauthorized",
				"message": "Invalid or expired token",
			})
		}

		// Set user context
		c.Locals("user_id", claims.UserID)
		c.Locals("user_email", claims.Email)
		c.Locals("session_id", claims.SessionID)
		c.Locals("user_roles", claims.Roles)
		c.Locals("user_permissions", claims.Permissions)

		return c.Next()
	}
}

// RequirePermission middleware checks if user has specific permission
func RequirePermission(permission string) fiber.Handler {
	return func(c fiber.Ctx) error {
		// Get user permissions from context
		permissions, ok := c.Locals("user_permissions").([]string)
		if !ok {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":   "forbidden",
				"message": "Access denied",
			})
		}

		// Check if user has the required permission
		hasPermission := false
		for _, perm := range permissions {
			if perm == permission {
				hasPermission = true
				break
			}
			// Check for wildcard permissions
			if strings.HasSuffix(perm, ":*") {
				permPrefix := strings.TrimSuffix(perm, "*")
				if strings.HasPrefix(permission, permPrefix) {
					hasPermission = true
					break
				}
			}
		}

		if !hasPermission {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":   "forbidden",
				"message": "Insufficient permissions",
			})
		}

		return c.Next()
	}
}

// RequireRole middleware checks if user has specific role
func RequireRole(role string) fiber.Handler {
	return func(c fiber.Ctx) error {
		// Get user roles from context
		roles, ok := c.Locals("user_roles").([]string)
		if !ok {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":   "forbidden",
				"message": "Access denied",
			})
		}

		// Check if user has the required role
		hasRole := false
		for _, userRole := range roles {
			if userRole == role {
				hasRole = true
				break
			}
		}

		if !hasRole {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":   "forbidden",
				"message": "Insufficient role",
			})
		}

		return c.Next()
	}
}

// OptionalAuth middleware validates JWT token if present but doesn't require it
func OptionalAuth() fiber.Handler {
	return func(c fiber.Ctx) error {
		// Get token from Authorization header
		authHeader := c.Get("Authorization")
		if authHeader == "" {
			return c.Next() // No token, continue without auth
		}

		// Extract token
		token, err := jwt.ExtractTokenFromHeader(authHeader)
		if err != nil {
			return c.Next() // Invalid format, continue without auth
		}

		// Create a temporary token manager for validation
		tokenManager := jwt.NewTokenManager("your-secret", 0, 0, "issuer")
		
		// Validate token
		claims, err := tokenManager.ValidateToken(token)
		if err != nil {
			return c.Next() // Invalid token, continue without auth
		}

		// Set user context if token is valid
		c.Locals("user_id", claims.UserID)
		c.Locals("user_email", claims.Email)
		c.Locals("session_id", claims.SessionID)
		c.Locals("user_roles", claims.Roles)
		c.Locals("user_permissions", claims.Permissions)

		return c.Next()
	}
}
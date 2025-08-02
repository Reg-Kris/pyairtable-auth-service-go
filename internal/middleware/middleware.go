package middleware

import (
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	httpRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total number of HTTP requests",
		},
		[]string{"method", "path", "status"},
	)

	httpRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request duration in seconds",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"method", "path"},
	)
)

// RequestID middleware adds a unique request ID to each request
func RequestID() fiber.Handler {
	return func(c fiber.Ctx) error {
		// Check if request ID already exists
		requestID := c.Get("X-Request-ID")
		if requestID == "" {
			requestID = uuid.New().String()
		}

		// Set request ID in context and response header
		c.Locals("request_id", requestID)
		c.Set("X-Request-ID", requestID)

		return c.Next()
	}
}

// Metrics middleware collects Prometheus metrics
func Metrics() fiber.Handler {
	return func(c fiber.Ctx) error {
		start := time.Now()
		path := c.Route().Path
		method := c.Method()

		// Continue processing request
		err := c.Next()

		// Record metrics
		duration := time.Since(start).Seconds()
		status := c.Response().StatusCode()

		httpRequestsTotal.WithLabelValues(method, path, string(rune(status))).Inc()
		httpRequestDuration.WithLabelValues(method, path).Observe(duration)

		return err
	}
}

// ErrorHandler handles errors and returns consistent error responses
func ErrorHandler(c fiber.Ctx, err error) error {
	// Default error code
	code := fiber.StatusInternalServerError

	// Check if it's a Fiber error
	if e, ok := err.(*fiber.Error); ok {
		code = e.Code
	}

	// Get request ID for error tracking
	requestID := c.Locals("request_id")

	// Return error response
	return c.Status(code).JSON(fiber.Map{
		"error":      "internal_error",
		"message":    err.Error(),
		"request_id": requestID,
		"timestamp":  time.Now().UTC(),
	})
}

// SecurityHeaders middleware adds security headers
func SecurityHeaders() fiber.Handler {
	return func(c fiber.Ctx) error {
		// Set security headers
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("X-XSS-Protection", "1; mode=block")
		c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")

		return c.Next()
	}
}

// RateLimitConfig represents rate limiting configuration
type RateLimitConfig struct {
	Max        int           // Maximum number of requests
	Expiration time.Duration // Time window for rate limiting
	KeyGenerator func(c fiber.Ctx) string // Function to generate rate limit key
	LimitReached fiber.Handler // Handler called when limit is reached
}

// RateLimit middleware provides rate limiting functionality
func RateLimit(config RateLimitConfig) fiber.Handler {
	// In a real implementation, this would use Redis or another store
	// For now, we'll use an in-memory store (not suitable for production)
	store := make(map[string]int)
	
	return func(c fiber.Ctx) error {
		key := config.KeyGenerator(c)
		
		// Get current count (simplified implementation)
		count := store[key]
		
		if count >= config.Max {
			if config.LimitReached != nil {
				return config.LimitReached(c)
			}
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error":   "rate_limit_exceeded",
				"message": "Too many requests",
			})
		}
		
		// Increment counter (simplified implementation)
		store[key] = count + 1
		
		// Set rate limit headers
		c.Set("X-RateLimit-Limit", string(rune(config.Max)))
		c.Set("X-RateLimit-Remaining", string(rune(config.Max-count-1)))
		c.Set("X-RateLimit-Reset", string(rune(time.Now().Add(config.Expiration).Unix())))
		
		return c.Next()
	}
}

// IPBasedRateLimit creates an IP-based rate limiter
func IPBasedRateLimit(max int, expiration time.Duration) fiber.Handler {
	return RateLimit(RateLimitConfig{
		Max:        max,
		Expiration: expiration,
		KeyGenerator: func(c fiber.Ctx) string {
			return c.IP()
		},
	})
}

// UserBasedRateLimit creates a user-based rate limiter
func UserBasedRateLimit(max int, expiration time.Duration) fiber.Handler {
	return RateLimit(RateLimitConfig{
		Max:        max,
		Expiration: expiration,
		KeyGenerator: func(c fiber.Ctx) string {
			userID := c.Locals("user_id")
			if userID != nil {
				return "user:" + string(rune(userID.(uint)))
			}
			return c.IP() // Fallback to IP if user not authenticated
		},
	})
}

// BruteForceProtection provides brute force protection for login endpoints
func BruteForceProtection(maxAttempts int, blockDuration time.Duration) fiber.Handler {
	// In a real implementation, this would use Redis or database
	// For now, we'll use an in-memory store (not suitable for production)
	attempts := make(map[string]int)
	blockedUntil := make(map[string]time.Time)
	
	return func(c fiber.Ctx) error {
		key := c.IP() // Could also include email or other identifiers
		
		// Check if IP is currently blocked
		if blockedTime, exists := blockedUntil[key]; exists {
			if time.Now().Before(blockedTime) {
				return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
					"error":   "brute_force_protection",
					"message": "Too many failed attempts. Please try again later.",
				})
			}
		}
		
		// Continue with request processing
		err := c.Next()
		
		// Check if this was a failed login attempt
		if c.Response().StatusCode() == fiber.StatusUnauthorized {
			attempts[key]++
			
			if attempts[key] >= maxAttempts {
				// Block the IP
				blockedUntil[key] = time.Now().Add(blockDuration)
				delete(attempts, key) // Reset attempts after blocking
			}
		} else if c.Response().StatusCode() == fiber.StatusOK {
			// Reset attempts on successful login
			delete(attempts, key)
		}
		
		return err
	}
}

// AuditLog middleware logs important security events
func AuditLog() fiber.Handler {
	return func(c fiber.Ctx) error {
		// Get request info
		method := c.Method()
		path := c.Path()
		ip := c.IP()
		userAgent := c.Get("User-Agent")
		userID := c.Locals("user_id")
		
		// Continue processing request
		err := c.Next()
		
		// Log security-relevant events
		if shouldAuditLog(method, path, c.Response().StatusCode()) {
			// In a real implementation, this would write to audit log
			// For now, we'll just log to console
			logData := map[string]interface{}{
				"method":     method,
				"path":       path,
				"ip":         ip,
				"user_agent": userAgent,
				"user_id":    userID,
				"status":     c.Response().StatusCode(),
				"timestamp":  time.Now().UTC(),
			}
			
			// Log audit event (in production, use structured logging)
			_ = logData // Placeholder
		}
		
		return err
	}
}

func shouldAuditLog(method, path string, statusCode int) bool {
	// Define which events should be audited
	auditPaths := []string{
		"/auth/login",
		"/auth/register",
		"/auth/logout",
		"/admin",
	}
	
	for _, auditPath := range auditPaths {
		if path == auditPath || (len(path) > len(auditPath) && path[:len(auditPath)] == auditPath) {
			return true
		}
	}
	
	// Also audit all failed requests
	return statusCode >= 400
}
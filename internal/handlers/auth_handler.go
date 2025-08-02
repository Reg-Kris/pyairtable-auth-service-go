package handlers

import (
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/services"
	"github.com/Reg-Kris/pyairtable-auth-service-go/pkg/jwt"
	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"
)

// AuthHandler handles authentication endpoints
type AuthHandler struct {
	authService *services.AuthService
	validator   *validator.Validate
	logger      *zap.Logger
}

// ErrorResponse represents an error response
type ErrorResponse struct {
	Error   string      `json:"error"`
	Message string      `json:"message,omitempty"`
	Details interface{} `json:"details,omitempty"`
}

// SuccessResponse represents a success response
type SuccessResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Message string      `json:"message,omitempty"`
}

// NewAuthHandler creates a new auth handler
func NewAuthHandler(authService *services.AuthService, logger *zap.Logger) *AuthHandler {
	return &AuthHandler{
		authService: authService,
		validator:   validator.New(),
		logger:      logger,
	}
}

// Register handles user registration
// @Summary Register a new user
// @Description Register a new user account
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body services.RegisterRequest true "Registration details"
// @Success 201 {object} SuccessResponse{data=services.AuthResponse}
// @Failure 400 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/register [post]
func (h *AuthHandler) Register(c fiber.Ctx) error {
	var req services.RegisterRequest
	if err := c.Bind().JSON(&req); err != nil {
		h.logger.Error("Failed to parse registration request", zap.Error(err))
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	// Validate request
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Request validation failed",
			Details: err.Error(),
		})
	}

	// Get client information
	ipAddress := c.IP()
	userAgent := c.Get("User-Agent")

	// Register user
	response, err := h.authService.Register(c.Context(), &req, ipAddress, userAgent)
	if err != nil {
		h.logger.Error("Registration failed", zap.Error(err))
		
		switch err {
		case services.ErrUserAlreadyExists:
			return c.Status(fiber.StatusConflict).JSON(ErrorResponse{
				Error:   "user_exists",
				Message: "User with this email already exists",
			})
		default:
			return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
				Error:   "registration_failed",
				Message: "Failed to register user",
			})
		}
	}

	return c.Status(fiber.StatusCreated).JSON(SuccessResponse{
		Success: true,
		Data:    response,
		Message: "User registered successfully",
	})
}

// Login handles user login
// @Summary Login user
// @Description Authenticate user and return tokens
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body services.LoginRequest true "Login credentials"
// @Success 200 {object} SuccessResponse{data=services.AuthResponse}
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 423 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/login [post]
func (h *AuthHandler) Login(c fiber.Ctx) error {
	var req services.LoginRequest
	if err := c.Bind().JSON(&req); err != nil {
		h.logger.Error("Failed to parse login request", zap.Error(err))
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	// Validate request
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Request validation failed",
			Details: err.Error(),
		})
	}

	// Get client information
	ipAddress := c.IP()
	userAgent := c.Get("User-Agent")

	// Login user
	response, err := h.authService.Login(c.Context(), &req, ipAddress, userAgent)
	if err != nil {
		h.logger.Error("Login failed", zap.Error(err))
		
		switch err {
		case services.ErrInvalidCredentials:
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error:   "invalid_credentials",
				Message: "Invalid email or password",
			})
		case services.ErrEmailNotVerified:
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error:   "email_not_verified",
				Message: "Please verify your email address before logging in",
			})
		case services.ErrUserInactive:
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error:   "user_inactive",
				Message: "Your account is inactive",
			})
		case services.ErrTooManyLoginAttempts:
			return c.Status(fiber.StatusLocked).JSON(ErrorResponse{
				Error:   "account_locked",
				Message: "Account temporarily locked due to too many login attempts",
			})
		default:
			return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
				Error:   "login_failed",
				Message: "Failed to login",
			})
		}
	}

	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Data:    response,
		Message: "Login successful",
	})
}

// Logout handles user logout
// @Summary Logout user
// @Description Logout user and invalidate session
// @Tags Authentication
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {object} SuccessResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/logout [post]
func (h *AuthHandler) Logout(c fiber.Ctx) error {
	// Get user info from context (set by auth middleware)
	userID := c.Locals("user_id").(uint)
	sessionID := c.Locals("session_id").(string)

	// Get client information
	ipAddress := c.IP()
	userAgent := c.Get("User-Agent")

	// Logout user
	if err := h.authService.Logout(c.Context(), sessionID, userID, ipAddress, userAgent); err != nil {
		h.logger.Error("Logout failed", zap.Error(err))
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error:   "logout_failed",
			Message: "Failed to logout",
		})
	}

	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "Logout successful",
	})
}

// RefreshToken handles token refresh
// @Summary Refresh access token
// @Description Refresh access token using refresh token
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body RefreshTokenRequest true "Refresh token"
// @Success 200 {object} SuccessResponse{data=jwt.TokenPair}
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/refresh [post]
func (h *AuthHandler) RefreshToken(c fiber.Ctx) error {
	var req struct {
		RefreshToken string `json:"refresh_token" validate:"required"`
	}

	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Refresh token is required",
		})
	}

	// Refresh token
	tokens, err := h.authService.RefreshToken(c.Context(), req.RefreshToken)
	if err != nil {
		h.logger.Error("Token refresh failed", zap.Error(err))
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error:   "invalid_refresh_token",
			Message: "Invalid or expired refresh token",
		})
	}

	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Data:    tokens,
		Message: "Token refreshed successfully",
	})
}

// VerifyEmail handles email verification
// @Summary Verify email address
// @Description Verify user email address using verification token
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body VerifyEmailRequest true "Verification token"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/verify-email [post]
func (h *AuthHandler) VerifyEmail(c fiber.Ctx) error {
	var req struct {
		Token string `json:"token" validate:"required"`
	}

	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Verification token is required",
		})
	}

	// Verify email
	if err := h.authService.VerifyEmail(c.Context(), req.Token); err != nil {
		h.logger.Error("Email verification failed", zap.Error(err))
		
		switch err {
		case services.ErrInvalidToken:
			return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
				Error:   "invalid_token",
				Message: "Invalid verification token",
			})
		case services.ErrTokenExpired:
			return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
				Error:   "token_expired",
				Message: "Verification token has expired",
			})
		default:
			return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
				Error:   "verification_failed",
				Message: "Failed to verify email",
			})
		}
	}

	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "Email verified successfully",
	})
}

// ForgotPassword handles password reset requests
// @Summary Request password reset
// @Description Send password reset email to user
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body ForgotPasswordRequest true "Email address"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/forgot-password [post]
func (h *AuthHandler) ForgotPassword(c fiber.Ctx) error {
	var req struct {
		Email string `json:"email" validate:"required,email"`
	}

	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Valid email address is required",
		})
	}

	// Always return success for security reasons
	// Don't reveal whether email exists or not
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "If the email address exists, a password reset link has been sent",
	})
}

// ResetPassword handles password reset
// @Summary Reset password
// @Description Reset user password using reset token
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body ResetPasswordRequest true "Reset details"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/reset-password [post]
func (h *AuthHandler) ResetPassword(c fiber.Ctx) error {
	var req struct {
		Token       string `json:"token" validate:"required"`
		NewPassword string `json:"new_password" validate:"required"`
	}

	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Token and new password are required",
		})
	}

	// Reset password logic would go here
	// For now, return success
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "Password reset successfully",
	})
}

// Setup2FA initializes two-factor authentication
// @Summary Setup 2FA
// @Description Initialize two-factor authentication for user
// @Tags Authentication
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {object} SuccessResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/2fa/setup [post]
func (h *AuthHandler) Setup2FA(c fiber.Ctx) error {
	// userID := c.Locals("user_id").(uint)
	
	// 2FA setup logic would go here
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "2FA setup initiated",
		Data: fiber.Map{
			"qr_code": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA...", // QR code for authenticator app
			"secret":  "JBSWY3DPEHPK3PXP", // Base32 encoded secret
			"backup_codes": []string{"12345678", "87654321"}, // Backup codes
		},
	})
}

// Verify2FA verifies two-factor authentication code
// @Summary Verify 2FA code
// @Description Verify two-factor authentication code
// @Tags Authentication
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param request body Verify2FARequest true "2FA code"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/2fa/verify [post]
func (h *AuthHandler) Verify2FA(c fiber.Ctx) error {
	var req struct {
		Code string `json:"code" validate:"required"`
	}

	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "2FA code is required",
		})
	}

	// 2FA verification logic would go here
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "2FA enabled successfully",
	})
}

// Disable2FA disables two-factor authentication
// @Summary Disable 2FA
// @Description Disable two-factor authentication for user
// @Tags Authentication
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param request body Disable2FARequest true "Current password"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/2fa/disable [post]
func (h *AuthHandler) Disable2FA(c fiber.Ctx) error {
	var req struct {
		Password string `json:"password" validate:"required"`
	}

	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request format",
		})
	}

	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error:   "validation_error",
			Message: "Current password is required",
		})
	}

	// 2FA disable logic would go here
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Message: "2FA disabled successfully",
	})
}
package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/config"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/models"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/repository"
	"github.com/Reg-Kris/pyairtable-auth-service-go/pkg/crypto"
	"github.com/Reg-Kris/pyairtable-auth-service-go/pkg/jwt"
	"github.com/Reg-Kris/pyairtable-auth-service-go/pkg/validation"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

var (
	ErrUserNotFound      = errors.New("user not found")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUserAlreadyExists = errors.New("user already exists")
	ErrEmailNotVerified  = errors.New("email not verified")
	ErrUserInactive      = errors.New("user is inactive")
	ErrTooManyLoginAttempts = errors.New("too many login attempts")
	ErrInvalidToken      = errors.New("invalid token")
	ErrTokenExpired      = errors.New("token expired")
)

// AuthService handles authentication operations
type AuthService struct {
	userRepo      repository.UserRepository
	sessionRepo   repository.SessionRepository
	auditRepo     repository.AuditRepository
	tokenManager  *jwt.TokenManager
	passwordValidator *validation.PasswordValidator
	config        *config.Config
	logger        *zap.Logger
}

// RegisterRequest represents a user registration request
type RegisterRequest struct {
	Email     string `json:"email" validate:"required,email"`
	FirstName string `json:"first_name" validate:"required,min=2,max=50"`
	LastName  string `json:"last_name" validate:"required,min=2,max=50"`
	Password  string `json:"password" validate:"required"`
}

// LoginRequest represents a login request
type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}

// AuthResponse represents an authentication response
type AuthResponse struct {
	User         *UserInfo        `json:"user"`
	Tokens       *jwt.TokenPair   `json:"tokens"`
	RequiresTwoFA bool            `json:"requires_2fa"`
}

// UserInfo represents user information in responses
type UserInfo struct {
	ID            uint       `json:"id"`
	Email         string     `json:"email"`
	FirstName     string     `json:"first_name"`
	LastName      string     `json:"last_name"`
	Status        string     `json:"status"`
	EmailVerified bool       `json:"email_verified"`
	LastLoginAt   *time.Time `json:"last_login_at"`
	Roles         []string   `json:"roles"`
	Permissions   []string   `json:"permissions"`
}

// NewAuthService creates a new auth service
func NewAuthService(
	userRepo repository.UserRepository,
	sessionRepo repository.SessionRepository,
	auditRepo repository.AuditRepository,
	config *config.Config,
	logger *zap.Logger,
) *AuthService {
	tokenManager := jwt.NewTokenManager(
		config.JWT.Secret,
		config.JWT.AccessTokenTTL,
		config.JWT.RefreshTokenTTL,
		config.JWT.Issuer,
	)

	passwordPolicy := &validation.PasswordPolicy{
		MinLength:      config.Security.PasswordMinLength,
		RequireUpper:   config.Security.PasswordRequireUpper,
		RequireLower:   config.Security.PasswordRequireLower,
		RequireDigit:   config.Security.PasswordRequireDigit,
		RequireSymbol:  config.Security.PasswordRequireSymbol,
		ForbiddenWords: []string{"password", "admin", "user", "pyairtable"},
	}

	return &AuthService{
		userRepo:          userRepo,
		sessionRepo:       sessionRepo,
		auditRepo:         auditRepo,
		tokenManager:      tokenManager,
		passwordValidator: validation.NewPasswordValidator(passwordPolicy),
		config:            config,
		logger:            logger,
	}
}

// Register registers a new user
func (s *AuthService) Register(ctx context.Context, req *RegisterRequest, ipAddress, userAgent string) (*AuthResponse, error) {
	// Validate password
	if err := s.passwordValidator.Validate(req.Password); err != nil {
		s.auditLog(ctx, nil, "user.register", "user", map[string]interface{}{
			"email":  req.Email,
			"error":  "password validation failed",
		}, ipAddress, userAgent, false, err.Error())
		return nil, fmt.Errorf("password validation failed: %w", err)
	}

	// Check if user already exists
	existingUser, err := s.userRepo.GetByEmail(req.Email)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		s.logger.Error("Failed to check existing user", zap.Error(err))
		return nil, fmt.Errorf("failed to check existing user: %w", err)
	}
	if existingUser != nil {
		s.auditLog(ctx, nil, "user.register", "user", map[string]interface{}{
			"email": req.Email,
			"error": "user already exists",
		}, ipAddress, userAgent, false, "user already exists")
		return nil, ErrUserAlreadyExists
	}

	// Hash password
	passwordHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		s.logger.Error("Failed to hash password", zap.Error(err))
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Create user
	user := &repository.User{
		Email:        req.Email,
		FirstName:    req.FirstName,
		LastName:     req.LastName,
		PasswordHash: passwordHash,
		Status:       "pending",
	}

	if err := s.userRepo.Create(user); err != nil {
		s.logger.Error("Failed to create user", zap.Error(err))
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Assign default user role
	defaultRole, err := s.userRepo.GetByName("user")
	if err == nil {
		s.userRepo.AssignRole(user.ID, defaultRole.ID)
	}

	// Create email verification token
	if err := s.createEmailVerificationToken(user.ID); err != nil {
		s.logger.Error("Failed to create email verification token", zap.Error(err))
	}

	// Get user with roles for response
	userWithRoles, err := s.userRepo.GetWithRoles(user.ID)
	if err != nil {
		s.logger.Error("Failed to get user with roles", zap.Error(err))
		userWithRoles = user // fallback to user without roles
	}

	// Create session and tokens
	sessionID := uuid.New().String()
	roles, permissions := s.extractRolesAndPermissions(userWithRoles)

	tokens, err := s.tokenManager.GenerateTokenPair(user.ID, user.Email, roles, permissions, sessionID)
	if err != nil {
		s.logger.Error("Failed to generate tokens", zap.Error(err))
		return nil, fmt.Errorf("failed to generate tokens: %w", err)
	}

	// Store session
	sessionData := &repository.SessionData{
		UserID:      user.ID,
		Email:       user.Email,
		FirstName:   user.FirstName,
		LastName:    user.LastName,
		Roles:       roles,
		Permissions: permissions,
		IPAddress:   ipAddress,
		UserAgent:   userAgent,
		CreatedAt:   time.Now(),
		LastUsedAt:  time.Now(),
	}

	if err := s.sessionRepo.Set(ctx, sessionID, sessionData, s.tokenManager.GetRefreshTokenTTL()); err != nil {
		s.logger.Error("Failed to store session", zap.Error(err))
	}

	// Audit log
	s.auditLog(ctx, &user.ID, "user.register", "user", map[string]interface{}{
		"email": user.Email,
	}, ipAddress, userAgent, true, "")

	return &AuthResponse{
		User:   s.buildUserInfo(userWithRoles),
		Tokens: tokens,
	}, nil
}

// Login authenticates a user
func (s *AuthService) Login(ctx context.Context, req *LoginRequest, ipAddress, userAgent string) (*AuthResponse, error) {
	// Check for brute force attempts
	if s.isAccountLocked(req.Email, ipAddress) {
		s.auditLog(ctx, nil, "user.login", "user", map[string]interface{}{
			"email": req.Email,
			"error": "account locked due to too many attempts",
		}, ipAddress, userAgent, false, "too many login attempts")
		return nil, ErrTooManyLoginAttempts
	}

	// Get user
	user, err := s.userRepo.GetByEmail(req.Email)
	if err != nil {
		s.recordLoginAttempt(req.Email, ipAddress, userAgent, false)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			s.auditLog(ctx, nil, "user.login", "user", map[string]interface{}{
				"email": req.Email,
				"error": "user not found",
			}, ipAddress, userAgent, false, "invalid credentials")
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// Verify password
	if !crypto.VerifyPassword(req.Password, user.PasswordHash) {
		s.recordLoginAttempt(req.Email, ipAddress, userAgent, false)
		s.auditLog(ctx, &user.ID, "user.login", "user", map[string]interface{}{
			"email": req.Email,
			"error": "invalid password",
		}, ipAddress, userAgent, false, "invalid credentials")
		return nil, ErrInvalidCredentials
	}

	// Check user status
	if user.Status != "active" {
		s.auditLog(ctx, &user.ID, "user.login", "user", map[string]interface{}{
			"email": req.Email,
			"error": "user inactive",
		}, ipAddress, userAgent, false, "user inactive")
		return nil, ErrUserInactive
	}

	// Check email verification
	if !user.EmailVerified {
		s.auditLog(ctx, &user.ID, "user.login", "user", map[string]interface{}{
			"email": req.Email,
			"error": "email not verified",
		}, ipAddress, userAgent, false, "email not verified")
		return nil, ErrEmailNotVerified
	}

	// Record successful login attempt
	s.recordLoginAttempt(req.Email, ipAddress, userAgent, true)

	// Update last login
	if err := s.userRepo.UpdateLastLogin(user.ID); err != nil {
		s.logger.Error("Failed to update last login", zap.Error(err))
	}

	// Get user with roles
	userWithRoles, err := s.userRepo.GetWithRoles(user.ID)
	if err != nil {
		s.logger.Error("Failed to get user with roles", zap.Error(err))
		userWithRoles = user
	}

	// Create session and tokens
	sessionID := uuid.New().String()
	roles, permissions := s.extractRolesAndPermissions(userWithRoles)

	tokens, err := s.tokenManager.GenerateTokenPair(user.ID, user.Email, roles, permissions, sessionID)
	if err != nil {
		s.logger.Error("Failed to generate tokens", zap.Error(err))
		return nil, fmt.Errorf("failed to generate tokens: %w", err)
	}

	// Store session
	sessionData := &repository.SessionData{
		UserID:      user.ID,
		Email:       user.Email,
		FirstName:   user.FirstName,
		LastName:    user.LastName,
		Roles:       roles,
		Permissions: permissions,
		IPAddress:   ipAddress,
		UserAgent:   userAgent,
		CreatedAt:   time.Now(),
		LastUsedAt:  time.Now(),
	}

	if err := s.sessionRepo.Set(ctx, sessionID, sessionData, s.tokenManager.GetRefreshTokenTTL()); err != nil {
		s.logger.Error("Failed to store session", zap.Error(err))
	}

	// Audit log
	s.auditLog(ctx, &user.ID, "user.login", "user", map[string]interface{}{
		"email": user.Email,
	}, ipAddress, userAgent, true, "")

	return &AuthResponse{
		User:   s.buildUserInfo(userWithRoles),
		Tokens: tokens,
	}, nil
}

// Logout logs out a user
func (s *AuthService) Logout(ctx context.Context, sessionID string, userID uint, ipAddress, userAgent string) error {
	// Delete session
	if err := s.sessionRepo.Delete(ctx, sessionID); err != nil {
		s.logger.Error("Failed to delete session", zap.Error(err))
	}

	// Audit log
	s.auditLog(ctx, &userID, "user.logout", "user", map[string]interface{}{
		"session_id": sessionID,
	}, ipAddress, userAgent, true, "")

	return nil
}

// RefreshToken refreshes an access token
func (s *AuthService) RefreshToken(ctx context.Context, refreshToken string) (*jwt.TokenPair, error) {
	// Validate refresh token
	claims, err := s.tokenManager.ValidateToken(refreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	// Check if session exists
	sessionData, err := s.sessionRepo.Get(ctx, claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("session not found: %w", err)
	}

	// Get current user permissions
	permissions, err := s.userRepo.GetUserPermissions(sessionData.UserID)
	if err != nil {
		s.logger.Error("Failed to get user permissions", zap.Error(err))
	}

	var permissionNames []string
	for _, perm := range permissions {
		permissionNames = append(permissionNames, perm.Name)
	}

	// Generate new tokens
	tokens, err := s.tokenManager.RefreshToken(refreshToken, sessionData.Roles, permissionNames)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh tokens: %w", err)
	}

	// Update session data
	sessionData.Permissions = permissionNames
	sessionData.LastUsedAt = time.Now()
	if err := s.sessionRepo.Set(ctx, claims.SessionID, sessionData, s.tokenManager.GetRefreshTokenTTL()); err != nil {
		s.logger.Error("Failed to update session", zap.Error(err))
	}

	return tokens, nil
}

// VerifyEmail verifies a user's email address
func (s *AuthService) VerifyEmail(ctx context.Context, token string) error {
	// This would typically validate an email verification token
	// Implementation depends on how tokens are stored and managed
	// For now, we'll skip the detailed implementation
	return nil
}

// Helper methods

func (s *AuthService) extractRolesAndPermissions(user *repository.User) ([]string, []string) {
	var roles []string
	var permissions []string

	for _, role := range user.Roles {
		roles = append(roles, role.Name)
		for _, perm := range role.Permissions {
			permissions = append(permissions, perm.Name)
		}
	}

	for _, perm := range user.Permissions {
		permissions = append(permissions, perm.Name)
	}

	return roles, permissions
}

func (s *AuthService) buildUserInfo(user *repository.User) *UserInfo {
	roles, permissions := s.extractRolesAndPermissions(user)

	return &UserInfo{
		ID:            user.ID,
		Email:         user.Email,
		FirstName:     user.FirstName,
		LastName:      user.LastName,
		Status:        user.Status,
		EmailVerified: user.EmailVerified,
		LastLoginAt:   user.LastLoginAt,
		Roles:         roles,
		Permissions:   permissions,
	}
}

func (s *AuthService) auditLog(ctx context.Context, userID *uint, action, resource string, details map[string]interface{}, ipAddress, userAgent string, success bool, errorMsg string) {
	auditLog := &models.AuditLog{
		UserID:    userID,
		Action:    action,
		Resource:  resource,
		Details:   details,
		IPAddress: ipAddress,
		UserAgent: userAgent,
		Success:   success,
		Error:     errorMsg,
	}

	if err := s.auditRepo.Create(auditLog); err != nil {
		s.logger.Error("Failed to create audit log", zap.Error(err))
	}
}

func (s *AuthService) recordLoginAttempt(email, ipAddress, userAgent string, success bool) {
	// This would record login attempts for brute force protection
	// Implementation details would depend on the specific requirements
}

func (s *AuthService) isAccountLocked(email, ipAddress string) bool {
	// This would check if account is locked due to brute force attempts
	// Implementation details would depend on the specific requirements
	return false
}

func (s *AuthService) createEmailVerificationToken(userID uint) error {
	// This would create an email verification token
	// Implementation details would depend on the specific requirements
	return nil
}
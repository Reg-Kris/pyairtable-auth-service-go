package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// TwoFactorSecret represents a user's 2FA secret
type TwoFactorSecret struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	UserID    uint      `json:"user_id" gorm:"index;not null"`
	Secret    string    `json:"-" gorm:"not null"` // Hidden from JSON
	BackupCodes []string `json:"-" gorm:"type:text[]"` // Hidden from JSON
	Enabled   bool      `json:"enabled" gorm:"default:false"`
	EnabledAt *time.Time `json:"enabled_at"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// EmailVerificationToken represents an email verification token
type EmailVerificationToken struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	UserID    uint      `json:"user_id" gorm:"index;not null"`
	Token     string    `json:"token" gorm:"uniqueIndex;not null"`
	ExpiresAt time.Time `json:"expires_at" gorm:"not null"`
	VerifiedAt *time.Time `json:"verified_at"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// IsExpired checks if the token is expired
func (t *EmailVerificationToken) IsExpired() bool {
	return time.Now().After(t.ExpiresAt)
}

// IsVerified checks if the token has been used
func (t *EmailVerificationToken) IsVerified() bool {
	return t.VerifiedAt != nil
}

// IsValid checks if the token is valid
func (t *EmailVerificationToken) IsValid() bool {
	return !t.IsExpired() && !t.IsVerified()
}

// MarkAsVerified marks the token as verified
func (t *EmailVerificationToken) MarkAsVerified() {
	now := time.Now()
	t.VerifiedAt = &now
}

// OAuthAccount represents an OAuth account linked to a user
type OAuthAccount struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	UserID       uint      `json:"user_id" gorm:"index;not null"`
	Provider     string    `json:"provider" gorm:"not null"` // google, github, microsoft
	ProviderID   string    `json:"provider_id" gorm:"not null"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	Avatar       string    `json:"avatar"`
	AccessToken  string    `json:"-" gorm:"type:text"` // Hidden from JSON
	RefreshToken string    `json:"-" gorm:"type:text"` // Hidden from JSON
	ExpiresAt    *time.Time `json:"expires_at"`
	Scopes       []string  `json:"scopes" gorm:"type:text[]"`
	RawData      map[string]interface{} `json:"raw_data" gorm:"type:jsonb"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// BeforeCreate sets the ID using UUID
func (o *OAuthAccount) BeforeCreate(tx *gorm.DB) error {
	if o.ID == 0 {
		o.ID = uint(uuid.New().ID())
	}
	return nil
}

// IsTokenExpired checks if the access token is expired
func (o *OAuthAccount) IsTokenExpired() bool {
	return o.ExpiresAt != nil && time.Now().After(*o.ExpiresAt)
}

// LoginAttempt represents a login attempt for brute force protection
type LoginAttempt struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Email       string    `json:"email" gorm:"index;not null"`
	IPAddress   string    `json:"ip_address" gorm:"index;not null"`
	Success     bool      `json:"success" gorm:"default:false"`
	UserAgent   string    `json:"user_agent"`
	AttemptedAt time.Time `json:"attempted_at" gorm:"not null"`
	CreatedAt   time.Time `json:"created_at"`
}

// AuditLog represents an audit log entry
type AuditLog struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	UserID    *uint     `json:"user_id" gorm:"index"` // nullable for anonymous actions
	Action    string    `json:"action" gorm:"not null"`
	Resource  string    `json:"resource" gorm:"not null"`
	Details   map[string]interface{} `json:"details" gorm:"type:jsonb"`
	IPAddress string    `json:"ip_address"`
	UserAgent string    `json:"user_agent"`
	Success   bool      `json:"success" gorm:"default:true"`
	Error     string    `json:"error"`
	CreatedAt time.Time `json:"created_at"`
}

// RefreshToken represents a refresh token
type RefreshToken struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	UserID    uint      `json:"user_id" gorm:"index;not null"`
	Token     string    `json:"token" gorm:"uniqueIndex;not null"`
	ExpiresAt time.Time `json:"expires_at" gorm:"not null"`
	IsRevoked bool      `json:"is_revoked" gorm:"default:false"`
	RevokedAt *time.Time `json:"revoked_at"`
	IPAddress string    `json:"ip_address"`
	UserAgent string    `json:"user_agent"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// IsExpired checks if the token is expired
func (t *RefreshToken) IsExpired() bool {
	return time.Now().After(t.ExpiresAt)
}

// IsValid checks if the token is valid
func (t *RefreshToken) IsValid() bool {
	return !t.IsRevoked && !t.IsExpired()
}

// Revoke marks the token as revoked
func (t *RefreshToken) Revoke() {
	t.IsRevoked = true
	now := time.Now()
	t.RevokedAt = &now
}

// SecuritySettings represents user security settings
type SecuritySettings struct {
	ID                    uint      `json:"id" gorm:"primaryKey"`
	UserID                uint      `json:"user_id" gorm:"uniqueIndex;not null"`
	PasswordChangedAt     *time.Time `json:"password_changed_at"`
	ForcePasswordChange   bool      `json:"force_password_change" gorm:"default:false"`
	TwoFactorEnabled      bool      `json:"two_factor_enabled" gorm:"default:false"`
	TwoFactorMethod       string    `json:"two_factor_method"` // totp, sms, email
	LoginNotifications    bool      `json:"login_notifications" gorm:"default:true"`
	SuspiciousActivity    bool      `json:"suspicious_activity" gorm:"default:true"`
	SessionTimeout        int       `json:"session_timeout" gorm:"default:1440"` // minutes
	AllowedIPs            []string  `json:"allowed_ips" gorm:"type:text[]"`
	BlockedCountries      []string  `json:"blocked_countries" gorm:"type:text[]"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// RateLimitEntry represents a rate limit entry
type RateLimitEntry struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Key       string    `json:"key" gorm:"uniqueIndex;not null"` // IP or user ID
	Count     int       `json:"count" gorm:"default:1"`
	ExpiresAt time.Time `json:"expires_at" gorm:"not null"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// IsExpired checks if the rate limit entry is expired
func (r *RateLimitEntry) IsExpired() bool {
	return time.Now().After(r.ExpiresAt)
}

// Increment increments the count
func (r *RateLimitEntry) Increment() {
	r.Count++
}
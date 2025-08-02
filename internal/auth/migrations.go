package auth

import (
	"fmt"
	"strings"

	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/models"
	"gorm.io/gorm"
)

// RunMigrations runs all database migrations for the auth service
func RunMigrations(db *gorm.DB) error {
	// Auto-migrate all auth-specific models
	return db.AutoMigrate(
		&models.TwoFactorSecret{},
		&models.EmailVerificationToken{},
		&models.OAuthAccount{},
		&models.LoginAttempt{},
		&models.AuditLog{},
		&models.RefreshToken{},
		&models.SecuritySettings{},
		&models.RateLimitEntry{},
	)
}

// CreateDefaultRoles creates default roles if they don't exist
func CreateDefaultRoles(db *gorm.DB) error {
	// Define default roles
	defaultRoles := []struct {
		Name        string
		Description string
		IsSystem    bool
		Permissions []string
	}{
		{
			Name:        "admin",
			Description: "System administrator with full access",
			IsSystem:    true,
			Permissions: []string{
				"admin:manage",
				"users:read", "users:write", "users:delete",
				"roles:read", "roles:write", "roles:delete",
				"permissions:read", "permissions:write", "permissions:delete",
				"audit:read",
				"system:manage",
			},
		},
		{
			Name:        "user",
			Description: "Standard user with basic access",
			IsSystem:    true,
			Permissions: []string{
				"profile:read", "profile:write",
				"sessions:read", "sessions:write",
				"api_keys:read", "api_keys:write",
			},
		},
		{
			Name:        "readonly",
			Description: "Read-only access user",
			IsSystem:    true,
			Permissions: []string{
				"profile:read",
				"sessions:read",
				"api_keys:read",
			},
		},
	}

	// Create roles and permissions
	for _, roleData := range defaultRoles {
		// Check if role exists
		var existingRole Role
		if err := db.Where("name = ?", roleData.Name).First(&existingRole).Error; err == nil {
			continue // Role already exists
		}

		// Create permissions
		var permissions []Permission
		for _, permName := range roleData.Permissions {
			// Parse permission name
			resource := "system"
			action := permName
			if parts := strings.Split(permName, ":"); len(parts) == 2 {
				resource = parts[0]
				action = parts[1]
			}

			// Check if permission exists
			var permission Permission
			if err := db.Where("name = ?", permName).First(&permission).Error; err != nil {
				// Create permission
				permission = Permission{
					Name:        permName,
					Description: fmt.Sprintf("Permission to %s %s", action, resource),
					Resource:    resource,
					Action:      action,
				}
				if err := db.Create(&permission).Error; err != nil {
					return fmt.Errorf("failed to create permission %s: %w", permName, err)
				}
			}
			permissions = append(permissions, permission)
		}

		// Create role
		role := Role{
			Name:        roleData.Name,
			Description: roleData.Description,
			IsSystem:    roleData.IsSystem,
			Permissions: permissions,
		}

		if err := db.Create(&role).Error; err != nil {
			return fmt.Errorf("failed to create role %s: %w", roleData.Name, err)
		}
	}

	return nil
}

// Role and Permission types - these would typically be imported from pyairtable-go-shared
type Role struct {
	ID          uint         `json:"id" gorm:"primaryKey"`
	Name        string       `json:"name" gorm:"uniqueIndex;not null"`
	Description string       `json:"description"`
	IsSystem    bool         `json:"is_system" gorm:"default:false"`
	Permissions []Permission `json:"permissions" gorm:"many2many:role_permissions;"`
}

type Permission struct {
	ID          uint   `json:"id" gorm:"primaryKey"`
	Name        string `json:"name" gorm:"uniqueIndex;not null"`
	Description string `json:"description"`
	Resource    string `json:"resource" gorm:"not null"`
	Action      string `json:"action" gorm:"not null"`
}
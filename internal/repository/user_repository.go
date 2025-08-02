package repository

import (
	"fmt"
	"time"

	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/models"
	"gorm.io/gorm"
)

// UserRepository defines the interface for user data operations
type UserRepository interface {
	Create(user *User) error
	GetByID(id uint) (*User, error)
	GetByEmail(email string) (*User, error)
	Update(user *User) error
	Delete(id uint) error
	List(limit, offset int) ([]*User, error)
	UpdateLastLogin(userID uint) error
	UpdatePassword(userID uint, passwordHash string) error
	GetWithRoles(userID uint) (*User, error)
	AssignRole(userID, roleID uint) error
	RemoveRole(userID, roleID uint) error
	GetUserPermissions(userID uint) ([]Permission, error)
}

// User represents a simplified user model for the repository layer
type User struct {
	ID              uint      `json:"id" gorm:"primaryKey"`
	Email           string    `json:"email" gorm:"uniqueIndex;not null"`
	FirstName       string    `json:"first_name" gorm:"not null"`
	LastName        string    `json:"last_name" gorm:"not null"`
	PasswordHash    string    `json:"-" gorm:"not null"`
	Status          string    `json:"status" gorm:"default:'pending'"`
	EmailVerified   bool      `json:"email_verified" gorm:"default:false"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	LastLoginAt     *time.Time `json:"last_login_at"`
	LoginCount      int       `json:"login_count" gorm:"default:0"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	
	// Relationships
	Roles       []Role       `json:"roles" gorm:"many2many:user_roles;"`
	Permissions []Permission `json:"permissions" gorm:"many2many:user_permissions;"`
}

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

type userRepository struct {
	db *gorm.DB
}

// NewUserRepository creates a new user repository
func NewUserRepository(db *gorm.DB) UserRepository {
	return &userRepository{db: db}
}

func (r *userRepository) Create(user *User) error {
	return r.db.Create(user).Error
}

func (r *userRepository) GetByID(id uint) (*User, error) {
	var user User
	err := r.db.First(&user, id).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *userRepository) GetByEmail(email string) (*User, error) {
	var user User
	err := r.db.Where("email = ?", email).First(&user).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *userRepository) Update(user *User) error {
	return r.db.Save(user).Error
}

func (r *userRepository) Delete(id uint) error {
	return r.db.Delete(&User{}, id).Error
}

func (r *userRepository) List(limit, offset int) ([]*User, error) {
	var users []*User
	err := r.db.Order("created_at DESC").Limit(limit).Offset(offset).Find(&users).Error
	return users, err
}

func (r *userRepository) UpdateLastLogin(userID uint) error {
	now := time.Now()
	return r.db.Model(&User{}).Where("id = ?", userID).Updates(map[string]interface{}{
		"last_login_at": &now,
		"login_count":   gorm.Expr("login_count + 1"),
	}).Error
}

func (r *userRepository) UpdatePassword(userID uint, passwordHash string) error {
	return r.db.Model(&User{}).Where("id = ?", userID).Update("password_hash", passwordHash).Error
}

func (r *userRepository) GetWithRoles(userID uint) (*User, error) {
	var user User
	err := r.db.Preload("Roles").Preload("Roles.Permissions").First(&user, userID).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *userRepository) AssignRole(userID, roleID uint) error {
	user := &User{ID: userID}
	role := &Role{ID: roleID}
	return r.db.Model(user).Association("Roles").Append(role)
}

func (r *userRepository) RemoveRole(userID, roleID uint) error {
	user := &User{ID: userID}
	role := &Role{ID: roleID}
	return r.db.Model(user).Association("Roles").Delete(role)
}

func (r *userRepository) GetUserPermissions(userID uint) ([]Permission, error) {
	user, err := r.GetWithRoles(userID)
	if err != nil {
		return nil, err
	}

	permissionMap := make(map[uint]Permission)

	// Add direct permissions
	for _, permission := range user.Permissions {
		permissionMap[permission.ID] = permission
	}

	// Add role permissions
	for _, role := range user.Roles {
		for _, permission := range role.Permissions {
			permissionMap[permission.ID] = permission
		}
	}

	// Convert map to slice
	permissions := make([]Permission, 0, len(permissionMap))
	for _, permission := range permissionMap {
		permissions = append(permissions, permission)
	}

	return permissions, nil
}
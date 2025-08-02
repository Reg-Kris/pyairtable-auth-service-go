package repository

import (
	"gorm.io/gorm"
)

// RoleRepository defines the interface for role operations
type RoleRepository interface {
	Create(role *Role) error
	GetByID(id uint) (*Role, error)
	GetByName(name string) (*Role, error)
	Update(role *Role) error
	Delete(id uint) error
	List() ([]*Role, error)
	GetWithPermissions(id uint) (*Role, error)
	AssignPermission(roleID, permissionID uint) error
	RemovePermission(roleID, permissionID uint) error
}

type roleRepository struct {
	db *gorm.DB
}

// NewRoleRepository creates a new role repository
func NewRoleRepository(db *gorm.DB) RoleRepository {
	return &roleRepository{db: db}
}

func (r *roleRepository) Create(role *Role) error {
	return r.db.Create(role).Error
}

func (r *roleRepository) GetByID(id uint) (*Role, error) {
	var role Role
	err := r.db.First(&role, id).Error
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) GetByName(name string) (*Role, error) {
	var role Role
	err := r.db.Where("name = ?", name).First(&role).Error
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) Update(role *Role) error {
	return r.db.Save(role).Error
}

func (r *roleRepository) Delete(id uint) error {
	return r.db.Delete(&Role{}, id).Error
}

func (r *roleRepository) List() ([]*Role, error) {
	var roles []*Role
	err := r.db.Order("name").Find(&roles).Error
	return roles, err
}

func (r *roleRepository) GetWithPermissions(id uint) (*Role, error) {
	var role Role
	err := r.db.Preload("Permissions").First(&role, id).Error
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) AssignPermission(roleID, permissionID uint) error {
	role := &Role{ID: roleID}
	permission := &Permission{ID: permissionID}
	return r.db.Model(role).Association("Permissions").Append(permission)
}

func (r *roleRepository) RemovePermission(roleID, permissionID uint) error {
	role := &Role{ID: roleID}
	permission := &Permission{ID: permissionID}
	return r.db.Model(role).Association("Permissions").Delete(permission)
}
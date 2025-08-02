package repository

import (
	"time"

	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/models"
	"gorm.io/gorm"
)

// AuditRepository defines the interface for audit log operations
type AuditRepository interface {
	Create(log *models.AuditLog) error
	List(limit, offset int, filters map[string]interface{}) ([]*models.AuditLog, error)
	GetByUserID(userID uint, limit, offset int) ([]*models.AuditLog, error)
	GetByAction(action string, limit, offset int) ([]*models.AuditLog, error)
	GetByDateRange(start, end time.Time, limit, offset int) ([]*models.AuditLog, error)
	Count(filters map[string]interface{}) (int64, error)
}

type auditRepository struct {
	db *gorm.DB
}

// NewAuditRepository creates a new audit repository
func NewAuditRepository(db *gorm.DB) AuditRepository {
	return &auditRepository{db: db}
}

func (r *auditRepository) Create(log *models.AuditLog) error {
	return r.db.Create(log).Error
}

func (r *auditRepository) List(limit, offset int, filters map[string]interface{}) ([]*models.AuditLog, error) {
	var logs []*models.AuditLog
	query := r.db.Order("created_at DESC")

	// Apply filters
	for key, value := range filters {
		query = query.Where(key+" = ?", value)
	}

	err := query.Limit(limit).Offset(offset).Find(&logs).Error
	return logs, err
}

func (r *auditRepository) GetByUserID(userID uint, limit, offset int) ([]*models.AuditLog, error) {
	var logs []*models.AuditLog
	err := r.db.Where("user_id = ?", userID).Order("created_at DESC").Limit(limit).Offset(offset).Find(&logs).Error
	return logs, err
}

func (r *auditRepository) GetByAction(action string, limit, offset int) ([]*models.AuditLog, error) {
	var logs []*models.AuditLog
	err := r.db.Where("action = ?", action).Order("created_at DESC").Limit(limit).Offset(offset).Find(&logs).Error
	return logs, err
}

func (r *auditRepository) GetByDateRange(start, end time.Time, limit, offset int) ([]*models.AuditLog, error) {
	var logs []*models.AuditLog
	err := r.db.Where("created_at BETWEEN ? AND ?", start, end).Order("created_at DESC").Limit(limit).Offset(offset).Find(&logs).Error
	return logs, err
}

func (r *auditRepository) Count(filters map[string]interface{}) (int64, error) {
	var count int64
	query := r.db.Model(&models.AuditLog{})

	// Apply filters
	for key, value := range filters {
		query = query.Where(key+" = ?", value)
	}

	err := query.Count(&count).Error
	return count, err
}
package handlers

import (
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/services"
	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"
)

// UserHandler handles user management endpoints
type UserHandler struct {
	authService       *services.AuthService
	permissionService *services.PermissionService
	logger            *zap.Logger
}

// NewUserHandler creates a new user handler
func NewUserHandler(authService *services.AuthService, permissionService *services.PermissionService, logger *zap.Logger) *UserHandler {
	return &UserHandler{
		authService:       authService,
		permissionService: permissionService,
		logger:            logger,
	}
}

// GetCurrentUser gets current user info
func (h *UserHandler) GetCurrentUser(c fiber.Ctx) error {
	userID := c.Locals("user_id").(uint)
	
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Data: fiber.Map{
			"id":    userID,
			"email": c.Locals("user_email"),
			"roles": c.Locals("user_roles"),
		},
	})
}

// GetUserPermissions gets user permissions
func (h *UserHandler) GetUserPermissions(c fiber.Ctx) error {
	userID := c.Locals("user_id").(uint)
	permissions, _ := h.permissionService.GetUserPermissions(userID)
	
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{
		Success: true,
		Data:    fiber.Map{"permissions": permissions},
	})
}

// Admin handlers (stubs)
func (h *UserHandler) ListUsers(c fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{Success: true, Data: []interface{}{}})
}

func (h *UserHandler) GetUser(c fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{Success: true})
}

func (h *UserHandler) UpdateUserRoles(c fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{Success: true})
}

func (h *UserHandler) DeleteUser(c fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{Success: true})
}

func (h *UserHandler) GetAuditLogs(c fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(SuccessResponse{Success: true, Data: []interface{}{}})
}
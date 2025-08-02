// Package main provides the entry point for the PyAirtable Authentication Service
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/auth"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/config"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/handlers"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/middleware"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/repository"
	"github.com/Reg-Kris/pyairtable-auth-service-go/internal/services"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/limiter"
	"github.com/gofiber/fiber/v3/middleware/logger"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// @title PyAirtable Authentication Service API
// @version 1.0
// @description High-performance authentication and authorization service for PyAirtable
// @termsOfService http://swagger.io/terms/
// @contact.name API Support
// @contact.email support@pyairtable.com
// @license.name MIT
// @license.url https://opensource.org/licenses/MIT
// @host localhost:8080
// @BasePath /api/v1
// @securityDefinitions.apikey ApiKeyAuth
// @in header
// @name Authorization
func main() {
	// Initialize configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize logger
	logger, err := zap.NewProduction()
	if err != nil {
		log.Fatalf("Failed to initialize logger: %v", err)
	}
	defer logger.Sync()

	// Initialize database
	db, err := initDatabase(cfg)
	if err != nil {
		logger.Fatal("Failed to initialize database", zap.Error(err))
	}

	// Initialize Redis client
	redisClient := initRedis(cfg)

	// Initialize repositories
	userRepo := repository.NewUserRepository(db)
	roleRepo := repository.NewRoleRepository(db)
	sessionRepo := repository.NewSessionRepository(redisClient)
	auditRepo := repository.NewAuditRepository(db)

	// Initialize services
	authService := services.NewAuthService(userRepo, sessionRepo, auditRepo, cfg, logger)
	permissionService := services.NewPermissionService(roleRepo, redisClient, logger)
	oauthService := services.NewOAuthService(cfg, userRepo, logger)

	// Initialize Fiber app
	app := fiber.New(fiber.Config{
		ErrorHandler: middleware.ErrorHandler,
		BodyLimit:    1024 * 1024, // 1MB
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	})

	// Global middleware
	app.Use(recover.New())
	app.Use(logger.New())
	app.Use(helmet.New())
	app.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.Server.AllowedOrigins,
		AllowMethods:     "GET,POST,PUT,DELETE,OPTIONS",
		AllowHeaders:     "Origin,Content-Type,Accept,Authorization",
		AllowCredentials: true,
	}))

	// Rate limiting
	app.Use(limiter.New(limiter.Config{
		Max:        100,
		Expiration: 1 * time.Minute,
		KeyGenerator: func(c fiber.Ctx) string {
			return c.IP()
		},
	}))

	// Custom middleware
	app.Use(middleware.RequestID())
	app.Use(middleware.Metrics())

	// Initialize handlers
	authHandler := handlers.NewAuthHandler(authService, logger)
	oauthHandler := handlers.NewOAuthHandler(oauthService, logger)
	userHandler := handlers.NewUserHandler(authService, permissionService, logger)

	// Setup routes
	setupRoutes(app, authHandler, oauthHandler, userHandler, permissionService)

	// Health check
	app.Get("/health", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status":    "healthy",
			"timestamp": time.Now(),
			"service":   "pyairtable-auth-service",
			"version":   "1.0.0",
		})
	})

	// Start server
	port := fmt.Sprintf(":%d", cfg.Server.Port)
	logger.Info("Starting PyAirtable Auth Service", zap.String("port", port))

	// Graceful shutdown
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-c
		logger.Info("Shutting down server...")
		_ = app.ShutdownWithTimeout(30 * time.Second)
	}()

	if err := app.Listen(port); err != nil {
		logger.Fatal("Server failed to start", zap.Error(err))
	}
}

func initDatabase(cfg *config.Config) (*gorm.DB, error) {
	dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=%s port=%d sslmode=%s TimeZone=UTC",
		cfg.Database.Host,
		cfg.Database.User,
		cfg.Database.Password,
		cfg.Database.Name,
		cfg.Database.Port,
		cfg.Database.SSLMode,
	)

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	// Run migrations
	if err := auth.RunMigrations(db); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return db, nil
}

func initRedis(cfg *config.Config) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("%s:%d", cfg.Redis.Host, cfg.Redis.Port),
		Password: cfg.Redis.Password,
		DB:       cfg.Redis.DB,
	})
}

func setupRoutes(app *fiber.App, authHandler *handlers.AuthHandler, oauthHandler *handlers.OAuthHandler, userHandler *handlers.UserHandler, permissionService *services.PermissionService) {
	api := app.Group("/api/v1")

	// Authentication routes
	auth := api.Group("/auth")
	auth.Post("/register", authHandler.Register)
	auth.Post("/login", authHandler.Login)
	auth.Post("/logout", middleware.RequireAuth(permissionService), authHandler.Logout)
	auth.Post("/refresh", authHandler.RefreshToken)
	auth.Post("/verify-email", authHandler.VerifyEmail)
	auth.Post("/reset-password", authHandler.ResetPassword)
	auth.Post("/forgot-password", authHandler.ForgotPassword)
	auth.Get("/me", middleware.RequireAuth(permissionService), userHandler.GetCurrentUser)
	auth.Get("/permissions", middleware.RequireAuth(permissionService), userHandler.GetUserPermissions)

	// 2FA routes
	twofa := auth.Group("/2fa")
	twofa.Post("/setup", middleware.RequireAuth(permissionService), authHandler.Setup2FA)
	twofa.Post("/verify", middleware.RequireAuth(permissionService), authHandler.Verify2FA)
	twofa.Post("/disable", middleware.RequireAuth(permissionService), authHandler.Disable2FA)

	// OAuth routes
	oauth := api.Group("/oauth")
	oauth.Get("/google", oauthHandler.GoogleLogin)
	oauth.Get("/google/callback", oauthHandler.GoogleCallback)
	oauth.Get("/github", oauthHandler.GitHubLogin)
	oauth.Get("/github/callback", oauthHandler.GitHubCallback)
	oauth.Get("/microsoft", oauthHandler.MicrosoftLogin)
	oauth.Get("/microsoft/callback", oauthHandler.MicrosoftCallback)

	// Admin routes (require admin permissions)
	admin := api.Group("/admin", middleware.RequireAuth(permissionService), middleware.RequirePermission("admin:manage"))
	admin.Get("/users", userHandler.ListUsers)
	admin.Get("/users/:id", userHandler.GetUser)
	admin.Put("/users/:id/roles", userHandler.UpdateUserRoles)
	admin.Delete("/users/:id", userHandler.DeleteUser)
	admin.Get("/audit-logs", userHandler.GetAuditLogs)
}
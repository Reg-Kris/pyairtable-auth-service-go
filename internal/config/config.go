package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"github.com/spf13/viper"
)

// Config holds all configuration for the auth service
type Config struct {
	Server   ServerConfig   `mapstructure:"server"`
	Database DatabaseConfig `mapstructure:"database"`
	Redis    RedisConfig    `mapstructure:"redis"`
	JWT      JWTConfig      `mapstructure:"jwt"`
	OAuth    OAuthConfig    `mapstructure:"oauth"`
	Security SecurityConfig `mapstructure:"security"`
	Email    EmailConfig    `mapstructure:"email"`
	Logger   LoggerConfig   `mapstructure:"logger"`
}

type ServerConfig struct {
	Port           int      `mapstructure:"port"`
	Host           string   `mapstructure:"host"`
	AllowedOrigins []string `mapstructure:"allowed_origins"`
	Environment    string   `mapstructure:"environment"`
	Debug          bool     `mapstructure:"debug"`
}

type DatabaseConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	User     string `mapstructure:"user"`
	Password string `mapstructure:"password"`
	Name     string `mapstructure:"name"`
	SSLMode  string `mapstructure:"ssl_mode"`
}

type RedisConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	Password string `mapstructure:"password"`
	DB       int    `mapstructure:"db"`
}

type JWTConfig struct {
	Secret          string        `mapstructure:"secret"`
	AccessTokenTTL  time.Duration `mapstructure:"access_token_ttl"`
	RefreshTokenTTL time.Duration `mapstructure:"refresh_token_ttl"`
	Issuer          string        `mapstructure:"issuer"`
}

type OAuthConfig struct {
	Google    OAuthProviderConfig `mapstructure:"google"`
	GitHub    OAuthProviderConfig `mapstructure:"github"`
	Microsoft OAuthProviderConfig `mapstructure:"microsoft"`
}

type OAuthProviderConfig struct {
	ClientID     string   `mapstructure:"client_id"`
	ClientSecret string   `mapstructure:"client_secret"`
	RedirectURL  string   `mapstructure:"redirect_url"`
	Scopes       []string `mapstructure:"scopes"`
}

type SecurityConfig struct {
	PasswordMinLength    int           `mapstructure:"password_min_length"`
	PasswordRequireUpper bool          `mapstructure:"password_require_upper"`
	PasswordRequireLower bool          `mapstructure:"password_require_lower"`
	PasswordRequireDigit bool          `mapstructure:"password_require_digit"`
	PasswordRequireSymbol bool         `mapstructure:"password_require_symbol"`
	MaxLoginAttempts     int           `mapstructure:"max_login_attempts"`
	LoginAttemptWindow   time.Duration `mapstructure:"login_attempt_window"`
	AccountLockDuration  time.Duration `mapstructure:"account_lock_duration"`
	RateLimitRequests    int           `mapstructure:"rate_limit_requests"`
	RateLimitWindow      time.Duration `mapstructure:"rate_limit_window"`
	SessionTimeout       time.Duration `mapstructure:"session_timeout"`
}

type EmailConfig struct {
	SMTPHost     string `mapstructure:"smtp_host"`
	SMTPPort     int    `mapstructure:"smtp_port"`
	SMTPUser     string `mapstructure:"smtp_user"`
	SMTPPassword string `mapstructure:"smtp_password"`
	FromEmail    string `mapstructure:"from_email"`
	FromName     string `mapstructure:"from_name"`
}

type LoggerConfig struct {
	Level  string `mapstructure:"level"`
	Format string `mapstructure:"format"`
}

// Load loads configuration from various sources
func Load() (*Config, error) {
	// Load .env file if it exists
	_ = godotenv.Load()

	viper.SetConfigName("config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath("./configs")
	viper.AddConfigPath(".")

	// Set defaults
	setDefaults()

	// Automatically bind environment variables
	viper.AutomaticEnv()
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	// Read config file
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
	}

	// Override with environment variables
	bindEnvironmentVariables()

	var config Config
	if err := viper.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Validate required fields
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}

	return &config, nil
}

func setDefaults() {
	// Server defaults
	viper.SetDefault("server.port", 8080)
	viper.SetDefault("server.host", "0.0.0.0")
	viper.SetDefault("server.allowed_origins", []string{"*"})
	viper.SetDefault("server.environment", "development")
	viper.SetDefault("server.debug", false)

	// Database defaults
	viper.SetDefault("database.host", "localhost")
	viper.SetDefault("database.port", 5432)
	viper.SetDefault("database.user", "postgres")
	viper.SetDefault("database.password", "postgres")
	viper.SetDefault("database.name", "pyairtable_auth")
	viper.SetDefault("database.ssl_mode", "disable")

	// Redis defaults
	viper.SetDefault("redis.host", "localhost")
	viper.SetDefault("redis.port", 6379)
	viper.SetDefault("redis.password", "")
	viper.SetDefault("redis.db", 0)

	// JWT defaults
	viper.SetDefault("jwt.secret", "your-super-secret-jwt-key")
	viper.SetDefault("jwt.access_token_ttl", "15m")
	viper.SetDefault("jwt.refresh_token_ttl", "7d")
	viper.SetDefault("jwt.issuer", "pyairtable-auth-service")

	// OAuth defaults
	viper.SetDefault("oauth.google.scopes", []string{"openid", "profile", "email"})
	viper.SetDefault("oauth.github.scopes", []string{"user:email"})
	viper.SetDefault("oauth.microsoft.scopes", []string{"openid", "profile", "email"})

	// Security defaults
	viper.SetDefault("security.password_min_length", 8)
	viper.SetDefault("security.password_require_upper", true)
	viper.SetDefault("security.password_require_lower", true)
	viper.SetDefault("security.password_require_digit", true)
	viper.SetDefault("security.password_require_symbol", false)
	viper.SetDefault("security.max_login_attempts", 5)
	viper.SetDefault("security.login_attempt_window", "15m")
	viper.SetDefault("security.account_lock_duration", "30m")
	viper.SetDefault("security.rate_limit_requests", 100)
	viper.SetDefault("security.rate_limit_window", "1m")
	viper.SetDefault("security.session_timeout", "24h")

	// Email defaults
	viper.SetDefault("email.smtp_port", 587)
	viper.SetDefault("email.from_email", "noreply@pyairtable.com")
	viper.SetDefault("email.from_name", "PyAirtable")

	// Logger defaults
	viper.SetDefault("logger.level", "info")
	viper.SetDefault("logger.format", "json")
}

func bindEnvironmentVariables() {
	// Server
	bindEnvIfSet("SERVER_PORT", "server.port")
	bindEnvIfSet("SERVER_HOST", "server.host")
	bindEnvIfSet("SERVER_ALLOWED_ORIGINS", "server.allowed_origins")
	bindEnvIfSet("SERVER_ENVIRONMENT", "server.environment")
	bindEnvIfSet("SERVER_DEBUG", "server.debug")

	// Database
	bindEnvIfSet("DB_HOST", "database.host")
	bindEnvIfSet("DB_PORT", "database.port")
	bindEnvIfSet("DB_USER", "database.user")
	bindEnvIfSet("DB_PASSWORD", "database.password")
	bindEnvIfSet("DB_NAME", "database.name")
	bindEnvIfSet("DB_SSL_MODE", "database.ssl_mode")

	// Redis
	bindEnvIfSet("REDIS_HOST", "redis.host")
	bindEnvIfSet("REDIS_PORT", "redis.port")
	bindEnvIfSet("REDIS_PASSWORD", "redis.password")
	bindEnvIfSet("REDIS_DB", "redis.db")

	// JWT
	bindEnvIfSet("JWT_SECRET", "jwt.secret")
	bindEnvIfSet("JWT_ACCESS_TOKEN_TTL", "jwt.access_token_ttl")
	bindEnvIfSet("JWT_REFRESH_TOKEN_TTL", "jwt.refresh_token_ttl")
	bindEnvIfSet("JWT_ISSUER", "jwt.issuer")

	// OAuth
	bindEnvIfSet("OAUTH_GOOGLE_CLIENT_ID", "oauth.google.client_id")
	bindEnvIfSet("OAUTH_GOOGLE_CLIENT_SECRET", "oauth.google.client_secret")
	bindEnvIfSet("OAUTH_GOOGLE_REDIRECT_URL", "oauth.google.redirect_url")
	bindEnvIfSet("OAUTH_GITHUB_CLIENT_ID", "oauth.github.client_id")
	bindEnvIfSet("OAUTH_GITHUB_CLIENT_SECRET", "oauth.github.client_secret")
	bindEnvIfSet("OAUTH_GITHUB_REDIRECT_URL", "oauth.github.redirect_url")
	bindEnvIfSet("OAUTH_MICROSOFT_CLIENT_ID", "oauth.microsoft.client_id")
	bindEnvIfSet("OAUTH_MICROSOFT_CLIENT_SECRET", "oauth.microsoft.client_secret")
	bindEnvIfSet("OAUTH_MICROSOFT_REDIRECT_URL", "oauth.microsoft.redirect_url")

	// Email
	bindEnvIfSet("SMTP_HOST", "email.smtp_host")
	bindEnvIfSet("SMTP_PORT", "email.smtp_port")
	bindEnvIfSet("SMTP_USER", "email.smtp_user")
	bindEnvIfSet("SMTP_PASSWORD", "email.smtp_password")
	bindEnvIfSet("FROM_EMAIL", "email.from_email")
	bindEnvIfSet("FROM_NAME", "email.from_name")
}

func bindEnvIfSet(envKey, viperKey string) {
	if value := os.Getenv(envKey); value != "" {
		viper.Set(viperKey, value)
	}
}

func validateConfig(config *Config) error {
	if config.JWT.Secret == "" || config.JWT.Secret == "your-super-secret-jwt-key" {
		return fmt.Errorf("JWT secret must be set and not use default value")
	}

	if config.Database.Password == "" {
		return fmt.Errorf("database password is required")
	}

	return nil
}

// IsDevelopment returns true if running in development mode
func (c *Config) IsDevelopment() bool {
	return c.Server.Environment == "development"
}

// IsProduction returns true if running in production mode
func (c *Config) IsProduction() bool {
	return c.Server.Environment == "production"
}
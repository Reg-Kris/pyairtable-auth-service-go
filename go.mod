module github.com/Reg-Kris/pyairtable-auth-service-go

go 1.21

require (
	github.com/gofiber/fiber/v3 v3.0.0-beta.3
	github.com/gofiber/contrib/jwt v1.0.8
	github.com/golang-jwt/jwt/v5 v5.2.0
	gorm.io/gorm v1.25.5
	gorm.io/driver/postgres v1.5.4
	github.com/redis/go-redis/v9 v9.3.0
	github.com/go-playground/validator/v10 v10.16.0
	golang.org/x/crypto v0.17.0
	golang.org/x/oauth2 v0.15.0
	github.com/pquerna/otp v1.4.0
	github.com/google/uuid v1.4.0
	github.com/joho/godotenv v1.4.0
	github.com/stretchr/testify v1.8.4
	github.com/golang-migrate/migrate/v4 v4.17.0
	go.uber.org/zap v1.26.0
	github.com/prometheus/client_golang v1.17.0
	github.com/spf13/viper v1.18.2
	github.com/gofiber/contrib/swagger v1.0.0
	github.com/swaggo/swag v1.16.2
)

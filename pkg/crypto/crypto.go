package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// Argon2 parameters
	argon2Time    = 1
	argon2Memory  = 64 * 1024
	argon2Threads = 4
	argon2KeyLen  = 32
	saltLength    = 16
)

// HashPassword hashes a password using Argon2
func HashPassword(password string) (string, error) {
	// Generate a random salt
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}

	// Hash the password
	hash := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)

	// Encode the result
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	// Format: $argon2id$v=19$m=65536,t=1,p=4$salt$hash
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argon2Memory, argon2Time, argon2Threads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a password against its hash
func VerifyPassword(password, hashedPassword string) bool {
	// Parse the hash
	parts := strings.Split(hashedPassword, "$")
	if len(parts) != 6 {
		return false
	}

	// Verify it's argon2id
	if parts[1] != "argon2id" {
		return false
	}

	// Parse parameters
	var memory, time, threads uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}

	// Decode salt and hash
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}

	// Hash the provided password with the same parameters
	actualHash := argon2.IDKey([]byte(password), salt, time, memory, uint8(threads), uint32(len(expectedHash)))

	// Use constant-time comparison
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1
}

// GenerateSecureToken generates a cryptographically secure random token
func GenerateSecureToken(length int) (string, error) {
	if length <= 0 {
		return "", fmt.Errorf("token length must be positive")
	}

	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate secure token: %w", err)
	}

	return base64.URLEncoding.EncodeToString(bytes), nil
}

// GenerateAPIKey generates a secure API key with prefix
func GenerateAPIKey(prefix string) (string, string, error) {
	// Generate 32 random bytes for the key
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return "", "", fmt.Errorf("failed to generate API key: %w", err)
	}

	// Create the key string
	keyString := base64.RawURLEncoding.EncodeToString(keyBytes)
	fullKey := fmt.Sprintf("%s_%s", prefix, keyString)

	// Hash the full key for storage
	hashedKey, err := HashPassword(fullKey)
	if err != nil {
		return "", "", fmt.Errorf("failed to hash API key: %w", err)
	}

	return fullKey, hashedKey, nil
}

// HashAPIKey hashes an API key for secure storage
func HashAPIKey(apiKey string) (string, error) {
	return HashPassword(apiKey)
}

// VerifyAPIKey verifies an API key against its hash
func VerifyAPIKey(apiKey, hashedKey string) bool {
	return VerifyPassword(apiKey, hashedKey)
}

// GenerateBackupCodes generates 2FA backup codes
func GenerateBackupCodes(count int) ([]string, error) {
	if count <= 0 {
		return nil, fmt.Errorf("backup code count must be positive")
	}

	codes := make([]string, count)
	for i := 0; i < count; i++ {
		// Generate 8 random bytes
		bytes := make([]byte, 8)
		if _, err := rand.Read(bytes); err != nil {
			return nil, fmt.Errorf("failed to generate backup code: %w", err)
		}

		// Convert to hex and format as XXXX-XXXX
		code := fmt.Sprintf("%X", bytes)
		codes[i] = fmt.Sprintf("%s-%s", code[:4], code[4:8])
	}

	return codes, nil
}

// HashBackupCodes hashes backup codes for secure storage
func HashBackupCodes(codes []string) ([]string, error) {
	hashedCodes := make([]string, len(codes))
	for i, code := range codes {
		hashed, err := HashPassword(code)
		if err != nil {
			return nil, fmt.Errorf("failed to hash backup code: %w", err)
		}
		hashedCodes[i] = hashed
	}
	return hashedCodes, nil
}

// VerifyBackupCode verifies a backup code against hashed codes
func VerifyBackupCode(code string, hashedCodes []string) (bool, int) {
	for i, hashedCode := range hashedCodes {
		if VerifyPassword(code, hashedCode) {
			return true, i
		}
	}
	return false, -1
}
package validation

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// PasswordPolicy defines password requirements
type PasswordPolicy struct {
	MinLength      int
	RequireUpper   bool
	RequireLower   bool
	RequireDigit   bool
	RequireSymbol  bool
	ForbiddenWords []string
}

// PasswordValidator validates passwords against a policy
type PasswordValidator struct {
	policy *PasswordPolicy
}

// ValidationError represents a password validation error
type ValidationError struct {
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// ValidationErrors represents multiple validation errors
type ValidationErrors []ValidationError

func (ve ValidationErrors) Error() string {
	var messages []string
	for _, err := range ve {
		messages = append(messages, err.Error())
	}
	return strings.Join(messages, "; ")
}

// NewPasswordValidator creates a new password validator
func NewPasswordValidator(policy *PasswordPolicy) *PasswordValidator {
	return &PasswordValidator{
		policy: policy,
	}
}

// Validate validates a password against the policy
func (v *PasswordValidator) Validate(password string) error {
	var errors ValidationErrors

	// Check minimum length
	if len(password) < v.policy.MinLength {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: fmt.Sprintf("must be at least %d characters long", v.policy.MinLength),
		})
	}

	// Check for uppercase letter
	if v.policy.RequireUpper && !hasUppercase(password) {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: "must contain at least one uppercase letter",
		})
	}

	// Check for lowercase letter
	if v.policy.RequireLower && !hasLowercase(password) {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: "must contain at least one lowercase letter",
		})
	}

	// Check for digit
	if v.policy.RequireDigit && !hasDigit(password) {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: "must contain at least one digit",
		})
	}

	// Check for symbol
	if v.policy.RequireSymbol && !hasSymbol(password) {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: "must contain at least one special character",
		})
	}

	// Check for forbidden words
	if containsForbiddenWords(password, v.policy.ForbiddenWords) {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: "contains forbidden words or patterns",
		})
	}

	// Check for common patterns
	if hasCommonPatterns(password) {
		errors = append(errors, ValidationError{
			Field:   "password",
			Message: "contains common patterns that are easily guessable",
		})
	}

	if len(errors) > 0 {
		return errors
	}

	return nil
}

// EstimateStrength estimates password strength (0-4)
func (v *PasswordValidator) EstimateStrength(password string) int {
	score := 0

	// Length bonus
	if len(password) >= 8 {
		score++
	}
	if len(password) >= 12 {
		score++
	}

	// Character variety
	if hasUppercase(password) && hasLowercase(password) {
		score++
	}
	if hasDigit(password) {
		score++
	}
	if hasSymbol(password) {
		score++
	}

	// Penalties
	if hasCommonPatterns(password) {
		score--
	}
	if containsForbiddenWords(password, v.policy.ForbiddenWords) {
		score--
	}

	// Ensure score is within bounds
	if score < 0 {
		score = 0
	}
	if score > 4 {
		score = 4
	}

	return score
}

// GetStrengthText returns a text description of password strength
func GetStrengthText(strength int) string {
	switch strength {
	case 0:
		return "Very Weak"
	case 1:
		return "Weak"
	case 2:
		return "Fair"
	case 3:
		return "Good"
	case 4:
		return "Strong"
	default:
		return "Unknown"
	}
}

func hasUppercase(s string) bool {
	for _, r := range s {
		if unicode.IsUpper(r) {
			return true
		}
	}
	return false
}

func hasLowercase(s string) bool {
	for _, r := range s {
		if unicode.IsLower(r) {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool {
	for _, r := range s {
		if unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

func hasSymbol(s string) bool {
	for _, r := range s {
		if unicode.IsPunct(r) || unicode.IsSymbol(r) {
			return true
		}
	}
	return false
}

func containsForbiddenWords(password string, forbiddenWords []string) bool {
	passwordLower := strings.ToLower(password)
	for _, word := range forbiddenWords {
		if strings.Contains(passwordLower, strings.ToLower(word)) {
			return true
		}
	}
	return false
}

func hasCommonPatterns(password string) bool {
	// Check for common patterns
	patterns := []string{
		`123456`,
		`password`,
		`qwerty`,
		`abc123`,
		`(?i)password`,
		`(?i)admin`,
		`(?i)user`,
		`(?i)login`,
		`(.)\1{2,}`, // Repeated characters (3 or more)
		`012345`,
		`654321`,
	}

	for _, pattern := range patterns {
		matched, _ := regexp.MatchString(pattern, password)
		if matched {
			return true
		}
	}

	// Check for sequential characters
	if hasSequentialChars(password) {
		return true
	}

	return false
}

func hasSequentialChars(password string) bool {
	if len(password) < 3 {
		return false
	}

	for i := 0; i < len(password)-2; i++ {
		// Check for ascending sequence
		if password[i]+1 == password[i+1] && password[i+1]+1 == password[i+2] {
			return true
		}
		// Check for descending sequence
		if password[i]-1 == password[i+1] && password[i+1]-1 == password[i+2] {
			return true
		}
	}

	return false
}

// DefaultPasswordPolicy returns a default password policy
func DefaultPasswordPolicy() *PasswordPolicy {
	return &PasswordPolicy{
		MinLength:     8,
		RequireUpper:  true,
		RequireLower:  true,
		RequireDigit:  true,
		RequireSymbol: false,
		ForbiddenWords: []string{
			"password", "admin", "user", "login", "pyairtable",
			"123456", "qwerty", "abc123", "password123",
		},
	}
}

// StrictPasswordPolicy returns a strict password policy
func StrictPasswordPolicy() *PasswordPolicy {
	return &PasswordPolicy{
		MinLength:     12,
		RequireUpper:  true,
		RequireLower:  true,
		RequireDigit:  true,
		RequireSymbol: true,
		ForbiddenWords: []string{
			"password", "admin", "user", "login", "pyairtable",
			"123456", "qwerty", "abc123", "password123",
			"welcome", "company", "secret", "temp",
		},
	}
}
package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHashPassword(t *testing.T) {
	tests := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{
			name:     "valid password",
			password: "TestPassword123!",
			wantErr:  false,
		},
		{
			name:     "empty password",
			password: "",
			wantErr:  false, // Hash should work even for empty password
		},
		{
			name:     "long password",
			password: "ThisIsAVeryLongPasswordThatShouldStillWorkFineWithArgon2Hashing",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash, err := HashPassword(tt.password)
			
			if tt.wantErr {
				assert.Error(t, err)
				assert.Empty(t, hash)
			} else {
				assert.NoError(t, err)
				assert.NotEmpty(t, hash)
				
				// Hash should be different each time due to random salt
				hash2, err2 := HashPassword(tt.password)
				assert.NoError(t, err2)
				assert.NotEqual(t, hash, hash2)
				
				// But both should verify correctly
				assert.True(t, VerifyPassword(tt.password, hash))
				assert.True(t, VerifyPassword(tt.password, hash2))
			}
		})
	}
}

func TestVerifyPassword(t *testing.T) {
	tests := []struct {
		name     string
		password string
		setup    func(t *testing.T) string // Returns hash to test against
		want     bool
	}{
		{
			name:     "correct password",
			password: "TestPassword123!",
			setup: func(t *testing.T) string {
				hash, err := HashPassword("TestPassword123!")
				require.NoError(t, err)
				return hash
			},
			want: true,
		},
		{
			name:     "incorrect password",
			password: "WrongPassword",
			setup: func(t *testing.T) string {
				hash, err := HashPassword("TestPassword123!")
				require.NoError(t, err)
				return hash
			},
			want: false,
		},
		{
			name:     "empty password against empty hash",
			password: "",
			setup: func(t *testing.T) string {
				hash, err := HashPassword("")
				require.NoError(t, err)
				return hash
			},
			want: true,
		},
		{
			name:     "invalid hash format",
			password: "TestPassword123!",
			setup: func(t *testing.T) string {
				return "invalid-hash-format"
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash := tt.setup(t)
			result := VerifyPassword(tt.password, hash)
			assert.Equal(t, tt.want, result)
		})
	}
}

func TestGenerateSecureToken(t *testing.T) {
	tests := []struct {
		name    string
		length  int
		wantErr bool
	}{
		{
			name:    "valid length",
			length:  32,
			wantErr: false,
		},
		{
			name:    "zero length",
			length:  0,
			wantErr: true,
		},
		{
			name:    "negative length",
			length:  -1,
			wantErr: true,
		},
		{
			name:    "large length",
			length:  1024,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateSecureToken(tt.length)
			
			if tt.wantErr {
				assert.Error(t, err)
				assert.Empty(t, token)
			} else {
				assert.NoError(t, err)
				assert.NotEmpty(t, token)
				
				// Token should be different each time
				token2, err2 := GenerateSecureToken(tt.length)
				assert.NoError(t, err2)
				assert.NotEqual(t, token, token2)
			}
		})
	}
}

func TestGenerateAPIKey(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
	}{
		{
			name:   "standard prefix",
			prefix: "ak",
		},
		{
			name:   "custom prefix",
			prefix: "test",
		},
		{
			name:   "empty prefix",
			prefix: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fullKey, hashedKey, err := GenerateAPIKey(tt.prefix)
			
			assert.NoError(t, err)
			assert.NotEmpty(t, fullKey)
			assert.NotEmpty(t, hashedKey)
			
			if tt.prefix != "" {
				assert.Contains(t, fullKey, tt.prefix+"_")
			}
			
			// Verify the key works
			assert.True(t, VerifyAPIKey(fullKey, hashedKey))
			assert.False(t, VerifyAPIKey("wrong-key", hashedKey))
		})
	}
}

func TestGenerateBackupCodes(t *testing.T) {
	tests := []struct {
		name    string
		count   int
		wantErr bool
	}{
		{
			name:    "standard count",
			count:   10,
			wantErr: false,
		},
		{
			name:    "single code",
			count:   1,
			wantErr: false,
		},
		{
			name:    "zero count",
			count:   0,
			wantErr: true,
		},
		{
			name:    "negative count",
			count:   -1,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			codes, err := GenerateBackupCodes(tt.count)
			
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, codes)
			} else {
				assert.NoError(t, err)
				assert.Len(t, codes, tt.count)
				
				// Check format (should be XXXX-XXXX)
				for _, code := range codes {
					assert.Len(t, code, 9) // 4 + 1 + 4 characters
					assert.Contains(t, code, "-")
				}
				
				// All codes should be unique
				codeMap := make(map[string]bool)
				for _, code := range codes {
					assert.False(t, codeMap[code], "Duplicate code found: %s", code)
					codeMap[code] = true
				}
			}
		})
	}
}

func TestVerifyBackupCode(t *testing.T) {
	// Generate test codes
	originalCodes, err := GenerateBackupCodes(5)
	require.NoError(t, err)
	
	hashedCodes, err := HashBackupCodes(originalCodes)
	require.NoError(t, err)

	tests := []struct {
		name      string
		code      string
		wantFound bool
		wantIndex int
	}{
		{
			name:      "first code",
			code:      originalCodes[0],
			wantFound: true,
			wantIndex: 0,
		},
		{
			name:      "last code",
			code:      originalCodes[len(originalCodes)-1],
			wantFound: true,
			wantIndex: len(originalCodes) - 1,
		},
		{
			name:      "invalid code",
			code:      "XXXX-YYYY",
			wantFound: false,
			wantIndex: -1,
		},
		{
			name:      "empty code",
			code:      "",
			wantFound: false,
			wantIndex: -1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found, index := VerifyBackupCode(tt.code, hashedCodes)
			assert.Equal(t, tt.wantFound, found)
			assert.Equal(t, tt.wantIndex, index)
		})
	}
}

// Benchmark tests
func BenchmarkHashPassword(b *testing.B) {
	password := "TestPassword123!"
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := HashPassword(password)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyPassword(b *testing.B) {
	password := "TestPassword123!"
	hash, err := HashPassword(password)
	if err != nil {
		b.Fatal(err)
	}
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		VerifyPassword(password, hash)
	}
}
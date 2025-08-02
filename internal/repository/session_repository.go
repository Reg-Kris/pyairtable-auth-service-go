package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// SessionRepository defines the interface for session operations
type SessionRepository interface {
	Set(ctx context.Context, sessionID string, data *SessionData, ttl time.Duration) error
	Get(ctx context.Context, sessionID string) (*SessionData, error)
	Delete(ctx context.Context, sessionID string) error
	DeleteAllUserSessions(ctx context.Context, userID uint) error
	Exists(ctx context.Context, sessionID string) bool
	ExtendTTL(ctx context.Context, sessionID string, ttl time.Duration) error
	GetUserSessions(ctx context.Context, userID uint) ([]*SessionData, error)
}

// SessionData represents session information stored in Redis
type SessionData struct {
	UserID      uint      `json:"user_id"`
	Email       string    `json:"email"`
	FirstName   string    `json:"first_name"`
	LastName    string    `json:"last_name"`
	Roles       []string  `json:"roles"`
	Permissions []string  `json:"permissions"`
	IPAddress   string    `json:"ip_address"`
	UserAgent   string    `json:"user_agent"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsedAt  time.Time `json:"last_used_at"`
}

type sessionRepository struct {
	client *redis.Client
}

// NewSessionRepository creates a new session repository
func NewSessionRepository(client *redis.Client) SessionRepository {
	return &sessionRepository{client: client}
}

func (r *sessionRepository) Set(ctx context.Context, sessionID string, data *SessionData, ttl time.Duration) error {
	// Update last used timestamp
	data.LastUsedAt = time.Now()

	// Serialize session data
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal session data: %w", err)
	}

	// Store session data
	key := r.sessionKey(sessionID)
	if err := r.client.Set(ctx, key, jsonData, ttl).Err(); err != nil {
		return fmt.Errorf("failed to store session: %w", err)
	}

	// Add to user sessions set for easy lookup
	userSessionsKey := r.userSessionsKey(data.UserID)
	if err := r.client.SAdd(ctx, userSessionsKey, sessionID).Err(); err != nil {
		return fmt.Errorf("failed to add to user sessions: %w", err)
	}

	// Set TTL on user sessions set
	r.client.Expire(ctx, userSessionsKey, ttl+time.Hour) // Add buffer time

	return nil
}

func (r *sessionRepository) Get(ctx context.Context, sessionID string) (*SessionData, error) {
	key := r.sessionKey(sessionID)
	data, err := r.client.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, fmt.Errorf("session not found")
		}
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	var sessionData SessionData
	if err := json.Unmarshal([]byte(data), &sessionData); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session data: %w", err)
	}

	return &sessionData, nil
}

func (r *sessionRepository) Delete(ctx context.Context, sessionID string) error {
	// Get session data to find user ID
	sessionData, err := r.Get(ctx, sessionID)
	if err != nil {
		// Session doesn't exist, that's okay
		return nil
	}

	// Delete session
	key := r.sessionKey(sessionID)
	if err := r.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}

	// Remove from user sessions set
	userSessionsKey := r.userSessionsKey(sessionData.UserID)
	if err := r.client.SRem(ctx, userSessionsKey, sessionID).Err(); err != nil {
		return fmt.Errorf("failed to remove from user sessions: %w", err)
	}

	return nil
}

func (r *sessionRepository) DeleteAllUserSessions(ctx context.Context, userID uint) error {
	userSessionsKey := r.userSessionsKey(userID)

	// Get all session IDs for the user
	sessionIDs, err := r.client.SMembers(ctx, userSessionsKey).Result()
	if err != nil {
		return fmt.Errorf("failed to get user sessions: %w", err)
	}

	// Delete each session
	for _, sessionID := range sessionIDs {
		key := r.sessionKey(sessionID)
		r.client.Del(ctx, key)
	}

	// Delete the user sessions set
	if err := r.client.Del(ctx, userSessionsKey).Err(); err != nil {
		return fmt.Errorf("failed to delete user sessions set: %w", err)
	}

	return nil
}

func (r *sessionRepository) Exists(ctx context.Context, sessionID string) bool {
	key := r.sessionKey(sessionID)
	exists, err := r.client.Exists(ctx, key).Result()
	return err == nil && exists > 0
}

func (r *sessionRepository) ExtendTTL(ctx context.Context, sessionID string, ttl time.Duration) error {
	key := r.sessionKey(sessionID)
	if err := r.client.Expire(ctx, key, ttl).Err(); err != nil {
		return fmt.Errorf("failed to extend session TTL: %w", err)
	}
	return nil
}

func (r *sessionRepository) GetUserSessions(ctx context.Context, userID uint) ([]*SessionData, error) {
	userSessionsKey := r.userSessionsKey(userID)

	// Get all session IDs for the user
	sessionIDs, err := r.client.SMembers(ctx, userSessionsKey).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get user sessions: %w", err)
	}

	var sessions []*SessionData
	for _, sessionID := range sessionIDs {
		sessionData, err := r.Get(ctx, sessionID)
		if err != nil {
			// Session might have expired, remove from set
			r.client.SRem(ctx, userSessionsKey, sessionID)
			continue
		}
		sessions = append(sessions, sessionData)
	}

	return sessions, nil
}

func (r *sessionRepository) sessionKey(sessionID string) string {
	return fmt.Sprintf("session:%s", sessionID)
}

func (r *sessionRepository) userSessionsKey(userID uint) string {
	return fmt.Sprintf("user_sessions:%d", userID)
}
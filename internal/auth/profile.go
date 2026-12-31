package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

// UpdateProfile changes the signed-in user's display name.
func (service *Service) UpdateProfile(
	ctx context.Context, actor Actor, client ClientInfo, request UpdateProfileRequest,
) (UserWithRoles, error) {
	if request.DisplayName == nil {
		return UserWithRoles{}, ErrInvalidDisplayName
	}
	displayName, err := NormalizeDisplayName(*request.DisplayName)
	if err != nil {
		return UserWithRoles{}, err
	}

	var updated UserWithRoles
	err = service.database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		user, err := lockActiveActor(tx, actor)
		if err != nil {
			return err
		}
		if user.Version != request.Version {
			return ErrVersionConflict
		}
		if user.DisplayName == displayName {
			updated, err = loadUserWithRoles(tx, user.ID)
			return err
		}

		result := tx.Model(&User{}).
			Where("id = ? AND version = ?", user.ID, request.Version).
			Updates(map[string]any{
				"display_name": displayName,
				"updated_at":   gorm.Expr("now()"),
				"version":      gorm.Expr("version + 1"),
			})
		if result.Error != nil {
			return fmt.Errorf("update profile: %w", result.Error)
		}
		if result.RowsAffected == 0 {
			return userMutationConflict(tx, user.ID)
		}

		event := userAuditEvent(actor, client, "USER")
		event.EventName = "simple_siem.user.updated"
		event.TargetID = user.ID
		event.Action = "update_profile"
		event.Changes = map[string]any{
			"before": map[string]any{"displayName": user.DisplayName},
			"after":  map[string]any{"displayName": displayName},
		}
		if err := audit.Record(tx, event); err != nil {
			return err
		}
		updated, err = loadUserWithRoles(tx, user.ID)
		return err
	})
	if err != nil {
		return UserWithRoles{}, err
	}
	return updated, nil
}

// UpdateAvatar validates and replaces the actor's photo with a re-encoded PNG.
func (service *Service) UpdateAvatar(
	ctx context.Context, actor Actor, client ClientInfo, imageBytes []byte,
) (time.Time, error) {
	encoded, err := encodeAvatar(imageBytes)
	if err != nil {
		return time.Time{}, err
	}

	var updatedAt time.Time
	err = service.database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := lockActiveActor(tx, actor); err != nil {
			return err
		}
		if err := tx.Raw(`
			INSERT INTO user_avatars (user_id, image)
			VALUES (?, ?)
			ON CONFLICT (user_id) DO UPDATE
			SET image = EXCLUDED.image, updated_at = now()
			RETURNING updated_at`, actor.UserID, encoded).Scan(&updatedAt).Error; err != nil {
			return fmt.Errorf("store avatar: %w", err)
		}
		event := userAuditEvent(actor, client, "USER")
		event.EventName = "simple_siem.user.avatar_updated"
		event.TargetID = actor.UserID
		event.Action = "update_avatar"
		return audit.Record(tx, event)
	})
	if err != nil {
		return time.Time{}, err
	}
	return updatedAt, nil
}

// Avatar returns the actor's own photo.
func (service *Service) Avatar(ctx context.Context, actor Actor) (Avatar, error) {
	var row struct {
		Image     []byte
		UpdatedAt time.Time `gorm:"column:updated_at"`
	}
	err := service.database.WithContext(ctx).Raw(
		"SELECT image, updated_at FROM user_avatars WHERE user_id = ?", actor.UserID,
	).Scan(&row).Error
	if err != nil {
		return Avatar{}, fmt.Errorf("load avatar: %w", err)
	}
	if len(row.Image) == 0 {
		return Avatar{}, ErrAvatarNotFound
	}
	return Avatar{Image: row.Image, UpdatedAt: row.UpdatedAt}, nil
}

// RemoveAvatar deletes the actor's photo, if any.
func (service *Service) RemoveAvatar(ctx context.Context, actor Actor, client ClientInfo) error {
	return service.database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := lockActiveActor(tx, actor); err != nil {
			return err
		}
		result := tx.Exec("DELETE FROM user_avatars WHERE user_id = ?", actor.UserID)
		if result.Error != nil {
			return fmt.Errorf("delete avatar: %w", result.Error)
		}
		if result.RowsAffected == 0 {
			return nil
		}
		event := userAuditEvent(actor, client, "USER")
		event.EventName = "simple_siem.user.avatar_removed"
		event.TargetID = actor.UserID
		event.Action = "remove_avatar"
		return audit.Record(tx, event)
	})
}

// AvatarUpdatedAt returns when the user last replaced their photo, or nil when
// they have none.
func (service *Service) AvatarUpdatedAt(ctx context.Context, userID string) (*time.Time, error) {
	var row struct {
		UpdatedAt time.Time `gorm:"column:updated_at"`
	}
	err := service.database.WithContext(ctx).Raw(
		"SELECT updated_at FROM user_avatars WHERE user_id = ?", userID,
	).Scan(&row).Error
	if err != nil {
		return nil, fmt.Errorf("load avatar timestamp: %w", err)
	}
	if row.UpdatedAt.IsZero() {
		return nil, nil
	}
	return &row.UpdatedAt, nil
}

// encodeAvatar accepts a bounded raster image from its actual bytes and
// re-encodes it as PNG, dropping EXIF, colour profiles, and other metadata.
func encodeAvatar(imageBytes []byte) ([]byte, error) {
	if len(imageBytes) == 0 {
		return nil, ErrAvatarInvalid
	}
	if len(imageBytes) > MaxAvatarImageBytes {
		return nil, ErrAvatarTooLarge
	}
	if !hasAllowedAvatarSignature(imageBytes) {
		return nil, ErrAvatarFormat
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(imageBytes))
	if err != nil {
		return nil, ErrAvatarInvalid
	}
	switch format {
	case "png", "jpeg", "gif":
	default:
		return nil, ErrAvatarFormat
	}
	if config.Width < 1 || config.Height < 1 ||
		config.Width > MaxAvatarDimension || config.Height > MaxAvatarDimension ||
		int64(config.Width)*int64(config.Height) > MaxAvatarPixels {
		return nil, ErrAvatarDimensions
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(imageBytes))
	if err != nil || decodedFormat != format {
		return nil, ErrAvatarInvalid
	}
	var buffer bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.DefaultCompression}
	if err := encoder.Encode(&buffer, decoded); err != nil {
		return nil, fmt.Errorf("encode avatar: %w", err)
	}
	if buffer.Len() > MaxAvatarStoredBytes {
		return nil, ErrAvatarTooLarge
	}
	return buffer.Bytes(), nil
}

func hasAllowedAvatarSignature(imageBytes []byte) bool {
	return bytes.HasPrefix(imageBytes, []byte("\x89PNG\r\n\x1a\n")) ||
		bytes.HasPrefix(imageBytes, []byte{0xff, 0xd8, 0xff}) ||
		bytes.HasPrefix(imageBytes, []byte("GIF87a")) ||
		bytes.HasPrefix(imageBytes, []byte("GIF89a"))
}

// lockActiveActor rechecks the user's status and session inside the mutation
// transaction, so a disable committed after authentication still wins.
func lockActiveActor(tx *gorm.DB, actor Actor) (User, error) {
	user, err := loadUserForNoKeyUpdate(tx, actor.UserID)
	if errors.Is(err, ErrUserNotFound) {
		return User{}, ErrUnauthenticated
	}
	if err != nil {
		return User{}, err
	}
	if user.Status != StatusActive {
		return User{}, ErrUnauthenticated
	}
	var sessionExists bool
	if err := tx.Raw(
		"SELECT EXISTS (SELECT 1 FROM sessions WHERE id = ? AND user_id = ?)",
		actor.SessionID, actor.UserID,
	).Scan(&sessionExists).Error; err != nil {
		return User{}, fmt.Errorf("check actor session: %w", err)
	}
	if !sessionExists {
		return User{}, ErrUnauthenticated
	}
	return user, nil
}

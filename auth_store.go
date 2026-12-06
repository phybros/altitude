package main

import (
	"context"
	"database/sql"
	"time"
)

func (app *App) upsertAuthenticatedUser(ctx context.Context, identity AuthenticatedIdentity) (*CurrentUser, error) {
	email, err := normalizeEmail(identity.Email)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()

	tx, err := app.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var user CurrentUser
	var displayName, avatarURL sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.display_name, u.avatar_url
		FROM user_identities ui
		JOIN users u ON u.id = ui.user_id
		WHERE ui.provider = $1 AND ui.provider_subject = $2
	`, identity.Provider, identity.ProviderSubject).Scan(&user.ID, &user.Email, &displayName, &avatarURL)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	if err == sql.ErrNoRows {
		newID, err := randomToken(16)
		if err != nil {
			return nil, err
		}
		err = tx.QueryRowContext(ctx, `
			INSERT INTO users (id, email, display_name, avatar_url, created_at, updated_at, last_seen_at)
			VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), $5, $5, $5)
			ON CONFLICT (email) DO UPDATE SET
				display_name = COALESCE(NULLIF(excluded.display_name, ''), users.display_name),
				avatar_url = COALESCE(NULLIF(excluded.avatar_url, ''), users.avatar_url),
				updated_at = excluded.updated_at,
				last_seen_at = excluded.last_seen_at
			RETURNING id, email, display_name, avatar_url
		`, newID, email, identity.DisplayName, identity.AvatarURL, now).Scan(&user.ID, &user.Email, &displayName, &avatarURL)
		if err != nil {
			return nil, err
		}
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_identities (user_id, provider, provider_subject, provider_login, created_at, updated_at, last_used_at)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5, $5, $5)
		ON CONFLICT (provider, provider_subject) DO UPDATE SET
			provider_login = COALESCE(NULLIF(excluded.provider_login, ''), user_identities.provider_login),
			updated_at = excluded.updated_at,
			last_used_at = excluded.last_used_at
	`, user.ID, identity.Provider, identity.ProviderSubject, identity.ProviderLogin, now)
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE users SET
			display_name = COALESCE(NULLIF($2, ''), display_name),
			avatar_url = COALESCE(NULLIF($3, ''), avatar_url),
			updated_at = $4,
			last_seen_at = $4
		WHERE id = $1
	`, user.ID, identity.DisplayName, identity.AvatarURL, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	user.DisplayName = displayName.String
	user.AvatarURL = avatarURL.String
	if identity.DisplayName != "" {
		user.DisplayName = identity.DisplayName
	}
	if identity.AvatarURL != "" {
		user.AvatarURL = identity.AvatarURL
	}
	user.Provider = identity.Provider
	return &user, nil
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authentication

import (
	"context"
	"errors"
	"time"
)

// ErrWeChatPasswordDisabled indicates WeChat-only accounts cannot use passwords.
var ErrWeChatPasswordDisabled = errors.New("password authentication is disabled for the WeChat directory")

// ServiceTokenPrefix distinguishes WeChat service tokens from OAuth access tokens.
const ServiceTokenPrefix = "wxat_"

// WeChatDirectory is the subset of configured storage required by the user provider.
type WeChatDirectory interface {
	LookupWeChatUser(ctx context.Context, appID, openID, username string) (*UserDetails, error)
}

// WeChatStorageUserProvider uses Authelia's configured database as its user directory.
type WeChatStorageUserProvider struct{ directory WeChatDirectory }

func NewWeChatStorageUserProvider(directory WeChatDirectory) *WeChatStorageUserProvider {
	return &WeChatStorageUserProvider{directory: directory}
}

func (p *WeChatStorageUserProvider) StartupCheck() error {
	if p.directory == nil {
		return ErrOperationFailed
	}
	return nil
}

func (p *WeChatStorageUserProvider) lookup(appID, openID, username string) (*UserDetails, error) {
	if p.directory == nil {
		return nil, ErrOperationFailed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return p.directory.LookupWeChatUser(ctx, appID, openID, username)
}

func (p *WeChatStorageUserProvider) ResolveWeChatUser(appID, openID string) (*UserDetails, error) {
	if appID == "" || openID == "" {
		return nil, ErrUserNotFound
	}
	return p.lookup(appID, openID, "")
}

func (p *WeChatStorageUserProvider) GetDetails(username string) (*UserDetails, error) {
	if username == "" {
		return nil, ErrUserNotFound
	}
	return p.lookup("", "", username)
}

// LookupServiceToken validates a machine identity through the remote directory on every request.
func (p *WeChatStorageUserProvider) LookupServiceToken(ctx context.Context, token string) (*UserDetails, error) {
	directory, ok := p.directory.(interface {
		LookupServiceToken(context.Context, string) (*UserDetails, error)
	})
	if !ok {
		return nil, ErrUserNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return directory.LookupServiceToken(ctx, token)
}

func (p *WeChatStorageUserProvider) GetDetailsExtended(username string) (*UserDetailsExtended, error) {
	details, err := p.GetDetails(username)
	if err != nil {
		return nil, err
	}
	return &UserDetailsExtended{UserDetails: details, OIDCPreferredUsernameIsDisplayName: true}, nil
}

func (p *WeChatStorageUserProvider) CheckUserPassword(_, _ string) (bool, error) { return false, nil }
func (p *WeChatStorageUserProvider) UpdatePassword(_, _ string) error {
	return ErrWeChatPasswordDisabled
}
func (p *WeChatStorageUserProvider) ChangePassword(_, _, _ string) error {
	return ErrWeChatPasswordDisabled
}
func (p *WeChatStorageUserProvider) Close() error { return nil }

// GetDetailsCached rechecks the directory so disabling an account takes effect immediately.
func (p *WeChatStorageUserProvider) GetDetailsCached(username string) (*UserDetails, error) {
	return p.GetDetails(username)
}

func (p *WeChatStorageUserProvider) GetDetailsExtendedCached(username string) (*UserDetailsExtended, error) {
	return p.GetDetailsExtended(username)
}

func (p *WeChatStorageUserProvider) GetUser(username string) (*UserDetailsExtended, error) {
	return p.GetDetailsExtended(username)
}

// Manage WeChat users in the WeChat directory rather than through the generic portal.
func (p *WeChatStorageUserProvider) ListUsers() ([]UserDetailsExtended, error) {
	return nil, ErrOperationFailed
}
func (p *WeChatStorageUserProvider) AddUser(*UserDetailsExtended) error { return ErrOperationFailed }
func (p *WeChatStorageUserProvider) UpdateUserWithMask(string, *UserDetailsExtended, []string) error {
	return ErrOperationFailed
}
func (p *WeChatStorageUserProvider) DeleteUser(string) error         { return ErrOperationFailed }
func (p *WeChatStorageUserProvider) AddGroup(string) error           { return ErrOperationFailed }
func (p *WeChatStorageUserProvider) DeleteGroup(string) error        { return ErrOperationFailed }
func (p *WeChatStorageUserProvider) ListGroups() ([]string, error)   { return nil, ErrOperationFailed }
func (p *WeChatStorageUserProvider) IsExtraAttribute(string) bool    { return false }
func (p *WeChatStorageUserProvider) GetRequiredAttributes() []string { return nil }
func (p *WeChatStorageUserProvider) GetSupportedAttributes() map[string]UserManagementAttributeMetadata {
	return nil
}
func (p *WeChatStorageUserProvider) ValidateUserData(*UserDetailsExtended) error {
	return ErrOperationFailed
}
func (p *WeChatStorageUserProvider) ValidatePartialUpdate(*UserDetailsExtended, []string) error {
	return ErrOperationFailed
}
func (p *WeChatStorageUserProvider) ClearExtraAttribute(string, string) error {
	return ErrOperationFailed
}

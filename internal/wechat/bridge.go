// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package wechat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/authelia/authelia/v4/internal/authentication"
)

// Bridge connects the Authelia browser flow to the WeChat service.
type Bridge struct {
	base   string
	key    string
	client *http.Client
}

func NewBridge(base, key string) (*Bridge, error) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("wechat.bridge_url must be an absolute HTTP(S) origin")
	}
	if len(key) != 64 || strings.IndexFunc(key, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }) >= 0 {
		return nil, errors.New("wechat.bridge_key must be a 32-byte lowercase hexadecimal secret")
	}
	return &Bridge{base: strings.TrimSuffix(u.String(), "/"), key: key, client: &http.Client{
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (b *Bridge) request(ctx context.Context, path string, input, output any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, b.base+"/internal/authelia"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+b.key)
	request.Header.Set("Content-Type", "application/json")
	response, err := b.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusNotFound, http.StatusConflict:
		return ErrNotFound
	case http.StatusOK:
	default:
		return fmt.Errorf("wechat bridge returned HTTP %d", response.StatusCode)
	}
	envelope := struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}{}
	const maxResponse = 768 * 1024
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponse || json.Unmarshal(data, &envelope) != nil || envelope.Status != "OK" || len(envelope.Data) == 0 {
		return errors.New("invalid wechat bridge response")
	}
	return json.Unmarshal(envelope.Data, output)
}

type BridgeStart struct {
	Transaction  string    `json:"transaction"`
	TargetDomain string    `json:"target_domain"`
	ExpiresAt    time.Time `json:"expires_at"`
	Image        []byte    `json:"image_base64"`
}

func (b *Bridge) Start(ctx context.Context, domain, binding string) (result BridgeStart, err error) {
	err = b.request(ctx, "/qr/start", map[string]string{"target_domain": domain, "browser_binding": binding}, &result)
	return
}

type bridgeTransaction struct {
	Transaction    string `json:"transaction"`
	BrowserBinding string `json:"browser_binding"`
}

func (b *Bridge) Status(ctx context.Context, transaction, binding string) (string, error) {
	var result struct {
		Status string `json:"status"`
	}
	err := b.request(ctx, "/qr/status", bridgeTransaction{transaction, binding}, &result)
	return result.Status, err
}

type BridgeIdentity struct {
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Email       string    `json:"email"`
	Groups      []string  `json:"groups"`
	AppID       string    `json:"appid"`
	OpenID      string    `json:"openid"`
	Enabled     bool      `json:"enabled"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (i BridgeIdentity) Details() *authentication.UserDetails {
	result := &authentication.UserDetails{Username: i.Username, DisplayName: i.DisplayName, Groups: i.Groups}
	if i.Email != "" {
		result.Emails = []string{i.Email}
		result.EmailUnverified = true
	}
	return result
}

func (b *Bridge) Consume(ctx context.Context, transaction, binding string) (result BridgeIdentity, err error) {
	err = b.request(ctx, "/qr/consume", bridgeTransaction{transaction, binding}, &result)
	return
}

func (b *Bridge) Session(ctx context.Context, token string) (result BridgeIdentity, err error) {
	err = b.request(ctx, "/sessions/lookup", map[string]string{"access_token": token}, &result)
	return
}

// LookupServiceToken resolves an independent machine identity and its assigned group.
func (b *Bridge) LookupServiceToken(ctx context.Context, token string) (*authentication.UserDetails, error) {
	var result struct {
		ID        uint64    `json:"id"`
		Group     string    `json:"group"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := b.request(ctx, "/service-tokens/lookup", map[string]string{"access_token": token}, &result); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, authentication.ErrUserNotFound
		}
		return nil, err
	}
	if result.ID == 0 || strings.TrimSpace(result.Group) != result.Group || result.Group == "" || !result.ExpiresAt.After(time.Now()) {
		return nil, authentication.ErrUserNotFound
	}
	return &authentication.UserDetails{
		Username: fmt.Sprintf("service-token-%d", result.ID),
		Groups:   []string{result.Group},
	}, nil
}

func (b *Bridge) LookupWeChatUser(ctx context.Context, appID, openID, username string) (*authentication.UserDetails, error) {
	var result BridgeIdentity
	if err := b.request(ctx, "/users/lookup", map[string]string{"appid": appID, "openid": openID, "username": username}, &result); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, authentication.ErrUserNotFound
		}
		return nil, err
	}
	if result.Username == "" || (username != "" && result.Username != username) {
		return nil, authentication.ErrUserNotFound
	}
	return result.Details(), nil
}

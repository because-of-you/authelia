// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package wechat

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/authentication"
)

func TestWeChatBridge(t *testing.T) {
	key := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "incorrect bridge request", http.StatusBadRequest)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/authelia/qr/start":
			if body["browser_binding"] != "browser" || body["target_domain"] != "example.test" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"status":"OK","data":{"transaction":"transaction","image_base64":"AQID","target_domain":"example.test","expires_at":"2026-12-09T00:00:00Z"}}`))
		case "/internal/authelia/qr/consume":
			if body["transaction"] != "transaction" || body["browser_binding"] != "browser" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			fallthrough
		case "/internal/authelia/users/lookup":
			if body["username"] == "disabled" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"status":"OK","data":{"appid":"wx","openid":"openid","enabled":true,"username":"alice","display_name":"Alice","email":"alice@example.test","groups":["staff"]}}`))
		case "/internal/authelia/sessions/lookup":
			if body["access_token"] != "miniapp-token" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"status":"OK","data":{"appid":"wx","openid":"openid","enabled":false,"username":"alice","expires_at":"2026-12-09T00:00:00Z"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	bridge, err := NewBridge(server.URL, key)
	require.NoError(t, err)
	start, err := bridge.Start(t.Context(), "example.test", "browser")
	require.NoError(t, err)
	require.Equal(t, "transaction", start.Transaction)
	require.Equal(t, []byte{1, 2, 3}, start.Image)
	_, err = bridge.Consume(t.Context(), "transaction", "other-browser")
	require.ErrorIs(t, err, ErrNotFound)
	user, err := bridge.Consume(t.Context(), "transaction", "browser")
	require.NoError(t, err)
	require.Equal(t, "openid", user.OpenID)
	require.True(t, user.Enabled)
	require.True(t, user.Details().EmailUnverified)
	details, err := bridge.LookupWeChatUser(t.Context(), "wx", "openid", "")
	require.NoError(t, err)
	require.Equal(t, []string{"staff"}, details.Groups)
	_, err = bridge.LookupWeChatUser(t.Context(), "", "", "disabled")
	require.ErrorIs(t, err, authentication.ErrUserNotFound)
	session, err := bridge.Session(t.Context(), "miniapp-token")
	require.NoError(t, err)
	require.False(t, session.Enabled)
	require.False(t, session.ExpiresAt.IsZero())
}

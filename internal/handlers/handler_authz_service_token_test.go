// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/wechat"
)

func TestForwardAuthServiceToken(t *testing.T) {
	key := strings.Repeat("a", 64)
	token := authentication.ServiceTokenPrefix + strings.Repeat("b", 64)
	revoked := authentication.ServiceTokenPrefix + strings.Repeat("c", 64)
	expired := authentication.ServiceTokenPrefix + strings.Repeat("d", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/authelia/service-tokens/lookup" || r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var request map[string]string
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		expiresAt := time.Now().Add(time.Hour)
		switch request["access_token"] {
		case token:
		case expired:
			expiresAt = time.Now().Add(-time.Hour)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "OK",
			"data":   map[string]any{"id": 23, "group": "dbx_mcp", "expires_at": expiresAt},
		})
	}))
	t.Cleanup(server.Close)
	bridge, err := wechat.NewBridge(server.URL, key)
	require.NoError(t, err)

	authz := NewAuthzBuilder().WithImplementationForwardAuth().WithStrategies(
		NewHeaderAuthorizationAuthnStrategy(0, "Bearer"),
		NewHeaderProxyAuthorizationAuthnStrategy(0, "Basic"),
		NewCookieSessionAuthnStrategy(schema.NewRefreshIntervalDurationAlways()),
	).Build()
	for _, test := range []struct {
		name, host, credential string
		want                   int
	}{
		{"group is allowed", "db.example.com", token, fasthttp.StatusOK},
		{"different group is denied", "other.example.com", token, fasthttp.StatusForbidden},
		{"revoked", "db.example.com", revoked, fasthttp.StatusUnauthorized},
		{"expired", "db.example.com", expired, fasthttp.StatusUnauthorized},
		{"browser still redirects to login", "db.example.com", "", fasthttp.StatusSeeOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			mock := mocks.NewMockAutheliaCtx(t)
			defer mock.Close()
			mock.Ctx.Init2(nil, nil, true)
			mock.Ctx.Configuration.AccessControl = schema.AccessControl{
				DefaultPolicy: "deny",
				Rules: []schema.AccessControlRule{
					{Domains: []string{"db.example.com"}, Policy: "one_factor", Subjects: [][]string{{"group:dbx_mcp"}}},
					{Domains: []string{"other.example.com"}, Policy: "one_factor", Subjects: [][]string{{"group:admin"}}},
				},
			}
			mock.Ctx.Providers.Authorizer = authorization.NewAuthorizer(&mock.Ctx.Configuration)
			mock.Ctx.Providers.UserProvider = authentication.NewWeChatStorageUserProvider(bridge)
			setRequestForwardAuth(mock.Ctx, fasthttp.MethodPost, &url.URL{Scheme: "https", Host: test.host, Path: "/api/auth/check"}, true, false)
			if test.credential != "" {
				mock.Ctx.Request.Header.Set(fasthttp.HeaderAuthorization, "Bearer "+test.credential)
			}
			handleAuthzRequest(authz, mock.Ctx)
			require.Equal(t, test.want, mock.Ctx.Response.StatusCode())
			if test.want == fasthttp.StatusUnauthorized {
				require.Contains(t, string(mock.Ctx.Response.Header.Peek(fasthttp.HeaderWWWAuthenticate)), "invalid_token")
			}
		})
	}
}

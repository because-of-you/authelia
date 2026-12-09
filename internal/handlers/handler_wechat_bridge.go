// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"strings"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/wechat"
)

func (h *WeChatHandlers) createWeChatCode(ctx *middlewares.AutheliaCtx, domain, binding string) (string, []byte, time.Time, error) {
	if h.bridge != nil {
		result, err := h.bridge.Start(ctx, domain, binding)
		if err != nil {
			return "", nil, time.Time{}, err
		}
		now := time.Now()
		if !wechatValidHex(result.Transaction, 16) || !strings.EqualFold(result.TargetDomain, domain) ||
			wechat.ImageContentType(result.Image) == "" || !result.ExpiresAt.After(now) || result.ExpiresAt.After(now.Add(5*time.Minute)) {
			return "", nil, time.Time{}, errors.New("invalid wechat bridge challenge")
		}
		return result.Transaction, result.Image, result.ExpiresAt, nil
	}
	transaction, err := wechatRandom(16)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	image, err := h.client.QRCode(ctx, transaction)
	return transaction, image, time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second), err
}

func wechatBrowserChallengeError(ctx *middlewares.AutheliaCtx, err error) {
	if errors.Is(err, wechat.ErrNotFound) {
		wechatError(ctx, fasthttp.StatusNotFound, "授权请求不存在")
	} else {
		wechatError(ctx, fasthttp.StatusServiceUnavailable, "认证服务暂不可用")
	}
}

func (h *WeChatHandlers) consumeBridgeChallenge(ctx *middlewares.AutheliaCtx, transaction, binding string, challenge *wechat.Challenge) *authentication.UserDetails {
	if !challenge.ExpiresAt.After(time.Now()) {
		wechatError(ctx, fasthttp.StatusConflict, "授权请求已失效")
		return nil
	}
	identity, err := h.bridge.Consume(ctx, transaction, binding)
	if err != nil {
		if errors.Is(err, wechat.ErrNotFound) {
			wechatError(ctx, fasthttp.StatusConflict, "授权请求已失效")
		} else {
			wechatError(ctx, fasthttp.StatusServiceUnavailable, "认证服务暂不可用")
		}
		return nil
	}
	if !h.validBridgeIdentity(identity) || !identity.Enabled {
		wechatError(ctx, fasthttp.StatusUnauthorized, "账户不可用")
		return nil
	}
	if !wechatCheckBan(ctx, identity.Username) {
		return nil
	}
	challenge.AppID, challenge.OpenID = identity.AppID, identity.OpenID
	return identity.Details()
}

func (h *WeChatHandlers) bridgeSession(ctx *middlewares.AutheliaCtx, token string) (*wechatAuthenticatedSession, bool) {
	identity, err := h.bridge.Session(ctx, token)
	if err != nil {
		if errors.Is(err, wechat.ErrNotFound) {
			wechatError(ctx, fasthttp.StatusUnauthorized, "登录已过期，请重新登录")
		} else {
			wechatError(ctx, fasthttp.StatusServiceUnavailable, "认证服务暂不可用")
		}
		return nil, false
	}
	if !h.validBridgeIdentity(identity) || !identity.ExpiresAt.After(time.Now()) {
		wechatError(ctx, fasthttp.StatusUnauthorized, "账户不可用")
		return nil, false
	}
	return &wechatAuthenticatedSession{
		Details: identity.Details(), Enabled: identity.Enabled, Token: token,
		Session: wechat.MiniSession{Username: identity.Username, AppID: identity.AppID, OpenID: identity.OpenID, ExpiresAt: identity.ExpiresAt},
	}, true
}

func (h *WeChatHandlers) validBridgeIdentity(identity wechat.BridgeIdentity) bool {
	return identity.Username != "" && identity.AppID == h.appID && identity.OpenID != ""
}

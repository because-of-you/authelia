// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"
	"time"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/authorization"
)

func TestWeChatIsOneFactorAndHasItsOwnAMR(t *testing.T) {
	s := NewUserSession("alice")
	s.SetOneFactorWeChat(time.Unix(1700000000, 0))
	if got := s.AuthenticationLevel(false); got != authentication.OneFactor {
		t.Fatalf("expected one factor, got %v", got)
	}
	if s.AuthenticationMethodRefs.UsernameAndPassword || s.AuthenticationMethodRefs.KnowledgeBasedAuthentication || s.AuthenticationMethodRefs.TOTP || s.AuthenticationMethodRefs.WebAuthn {
		t.Fatal("wechat must not impersonate a different authentication method")
	}
	claims := s.AuthenticationMethodRefs.MarshalRFC8176()
	parsed := authorization.NewAuthenticationMethodsReferencesFromClaim(claims)
	if !parsed.WeChat || !parsed.FactorPossession() || parsed.MultiFactorAuthentication() {
		t.Fatalf("invalid AMR round trip: %+v", parsed)
	}
	s.WeChatBrowserBinding = "browser-binding"
	s.WeChatAppID, s.WeChatOpenID = "wx-test", "open-id"
	encoded, err := s.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	var loaded UserSession
	if _, err = loaded.UnmarshalMsg(encoded); err != nil {
		t.Fatal(err)
	}
	if loaded.Username != "alice" || !loaded.AuthenticationMethodRefs.WeChat || loaded.WeChatBrowserBinding != s.WeChatBrowserBinding || loaded.WeChatAppID != s.WeChatAppID || loaded.WeChatOpenID != s.WeChatOpenID {
		t.Fatal("WeChat session did not survive storage")
	}
}

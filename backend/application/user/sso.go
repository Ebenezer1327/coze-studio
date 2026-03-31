/*
 * Copyright 2025 coze-dev Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package user

import (
	"context"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/coze-dev/coze-studio/backend/pkg/errorx"
	"github.com/coze-dev/coze-studio/backend/types/consts"
	"github.com/coze-dev/coze-studio/backend/types/errno"
)

// PassportWebSSOExchange validates a JWT issued by your main site (e.g. Youwei) and returns a Coze session key.
// Claims must include "email" (registered claim sub may also be used as email if email is empty).
func (u *UserApplicationService) PassportWebSSOExchange(ctx context.Context, tokenString string) (
	sessionKey string, err error,
) {
	secret := os.Getenv(consts.SSOSharedSecret)
	if secret == "" {
		return "", errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("msg", "SSO is not configured"))
	}

	token, err := jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "bad token alg"))
		}
		return []byte(secret), nil
	})
	if err != nil || !token.Valid {
		return "", errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "invalid SSO token"))
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "invalid claims"))
	}

	email := strings.TrimSpace(strClaim(claims, "email"))
	if email == "" {
		email = strings.TrimSpace(strClaim(claims, "sub"))
	}
	if email == "" {
		return "", errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("msg", "SSO token missing email"))
	}

	userInfo, err := u.DomainSVC.EstablishSession(ctx, email)
	if err != nil {
		return "", err
	}

	return userInfo.SessionKey, nil
}

func strClaim(c jwt.MapClaims, key string) string {
	v, ok := c[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// SafeSSORedirectPath returns a relative path for post-login redirect. Open redirects are rejected.
func SafeSSORedirectPath(next string) string {
	next = strings.TrimSpace(next)
	if next == "" {
		return "/space"
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/space"
	}
	return next
}

// SSORedirectLocation builds the full redirect URL. If SSO_REDIRECT_BASE_URL is set (e.g. https://studio.example.com),
// the browser is sent there; otherwise a relative Location header is used (same host as the API request).
func SSORedirectLocation(next string) string {
	next = SafeSSORedirectPath(next)
	base := strings.TrimRight(os.Getenv(consts.SSORedirectBaseURL), "/")
	if base == "" {
		return next
	}
	return base + next
}

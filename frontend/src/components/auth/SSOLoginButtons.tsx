// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SSOLoginButtons · Renders SSO provider buttons on the login page.
 */

import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Lock, Shield, FolderOpen, Key, type LucideIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ssoApi, type SSOProviderPublic } from '@/lib/ssoApi';
import { useAuthStore } from '@/stores/authStore';
import { isDemoMode } from '@/demo/mode';
import { getApiErrorMessage } from '@/lib/api/errors';
import { returnPathAfterLogin } from '@/lib/returnPath';

const protocolIcons: Record<string, LucideIcon> = {
  oidc: Lock,
  saml: Shield,
  ldap: FolderOpen,
};

interface Props {
  onError?: (message: string) => void;
}

export default function SSOLoginButtons({ onError }: Props) {
  const { t } = useTranslation('auth');
  const navigate = useNavigate();
  const location = useLocation();
  const { loginWithSSO, setMfaPending } = useAuthStore();
  const [providers, setProviders] = useState<SSOProviderPublic[]>([]);
  const [loading, setLoading] = useState<string | null>(null);
  const [ldapProvider, setLdapProvider] = useState<SSOProviderPublic | null>(null);
  const [ldapCreds, setLdapCreds] = useState({ username: '', password: '' });

  useEffect(() => {
    // Demo mode is a read-only public build with no IdP. Never fetch or render
    // SSO providers, defense-in-depth so the mock adapter can never surface
    // provider data whose authorize_url would navigate to a real off-origin IdP.
    if (isDemoMode) return;
    ssoApi.getPublicProviders().then((res) => {
      setProviders(res.data);
    }).catch(() => {
      // Silently fail · SSO buttons just won't show
    });
  }, []);

  // SAML is intentionally excluded: its callback is not yet implemented (501), so
  // we never render a SAML login button that can't complete. OIDC + LDAP work.
  const oidcProviders = providers.filter((p) => p.protocol === 'oidc');
  const ldapProviders = providers.filter((p) => p.protocol === 'ldap');

  if (isDemoMode || (oidcProviders.length === 0 && ldapProviders.length === 0)) return null;

  // NOTE: the SSO callback page is
  // mounted at /auth/sso/callback (see App.tsx), this is the canonical
  // path. The backend services/sso.py default implicit allow is
  // PUBLIC_BASE_URL + /auth/callback (mismatch). Operators MUST either
  //   (a) set the SSO provider's extra_settings.allowed_redirect_uris to
  //       include `${origin}/auth/sso/callback`, OR
  //   (b) update the backend default in services/sso.py:1002 to
  //       `/auth/sso/callback` to match this canonical path.
  // The canonical path is fixed here because changing the route would
  // break every currently-configured IdP. See SSOCallbackPage.tsx.
  const redirectUri = `${window.location.origin}/auth/sso/callback`;

  /** SECURITY: Validate that an IdP authorize URL has a usable
   * scheme. We deliberately do NOT enforce same-origin here because the
   * IdP authorize URL is by definition off-origin (e.g. accounts.google.com).
   * Origin-matching is enforced for same-origin redirects only via
   * isSafeRedirect(); IdP authorize URLs are validated by the backend's
   * allow-list when the provider is configured.
   */
  const hasSafeScheme = (url: string): boolean => {
    try {
      const parsed = new URL(url);
      return parsed.protocol === 'https:' || parsed.protocol === 'http:';
    } catch {
      return false;
    }
  };

  const handleOIDC = async (provider: SSOProviderPublic) => {
    setLoading(provider.id);
    onError?.('');
    try {
      const { data } = await ssoApi.oidcAuthorize(provider.slug, redirectUri);
      // Store state for callback validation
      sessionStorage.setItem('sso_state', data.state);
      sessionStorage.setItem('sso_protocol', 'oidc');
      // The identity provider sends the browser back without it; the callback page reads it.
      sessionStorage.setItem('sso_next', returnPathAfterLogin(location.state, location.search));
      // SECURITY: refuse anything that isn't http(s), javascript:/data:
      // URIs must never navigate the top window.
      if (!hasSafeScheme(data.authorize_url)) {
        onError?.(t('ssoError'));
        setLoading(null);
        return;
      }
      window.location.href = data.authorize_url;
    } catch (e: unknown) {
      const axiosErr = e as import('axios').AxiosError<{ detail?: string }>;
      onError?.(getApiErrorMessage(axiosErr, t('ssoError')));
      setLoading(null);
    }
  };

  const handleSAML = async (provider: SSOProviderPublic) => {
    setLoading(provider.id);
    try {
      const { data } = await ssoApi.samlLogin(provider.slug, redirectUri);
      sessionStorage.setItem('sso_state', data.state);
      sessionStorage.setItem('sso_protocol', 'saml');
      if (!hasSafeScheme(data.authorize_url)) {
        onError?.(t('ssoError'));
        setLoading(null);
        return;
      }
      window.location.href = data.authorize_url;
    } catch (e: unknown) {
      const axiosErr = e as import('axios').AxiosError<{ detail?: string }>;
      onError?.(getApiErrorMessage(axiosErr, t('ssoError')));
      setLoading(null);
    }
  };

  const handleLDAP = async () => {
    if (!ldapProvider) return;
    setLoading(ldapProvider.id);
    onError?.('');
    try {
      const { data } = await ssoApi.ldapAuthenticate(
        ldapProvider.slug,
        ldapCreds.username,
        ldapCreds.password,
      );
      // The account has MFA: no session yet. The login page shows its code form
      // as soon as this is set, the same way as after a password or an OIDC sign-in.
      if (data.require_mfa && data.mfa_token) {
        setMfaPending(data.mfa_token);
        return;
      }
      // Use the auth store to properly set tokens and user state
      await loginWithSSO(data.access_token, data.refresh_token);
      navigate(returnPathAfterLogin(location.state, location.search), { replace: true });
    } catch (e: unknown) {
      const axiosErr = e as import('axios').AxiosError<{ detail?: string }>;
      onError?.(getApiErrorMessage(axiosErr, t('ldapError')));
      setLoading(null);
    }
  };

  const handleClick = (provider: SSOProviderPublic) => {
    switch (provider.protocol) {
      case 'oidc':
        handleOIDC(provider);
        break;
      case 'saml':
        handleSAML(provider);
        break;
      case 'ldap':
        setLdapProvider(provider);
        break;
    }
  };

  return (
    <div className="mt-6">
      {/* Divider */}
      <div className="relative my-4">
        <div className="absolute inset-0 flex items-center">
          <div className="w-full border-t border-border" />
        </div>
        <div className="relative flex justify-center text-sm">
          <span className="bg-card px-2 text-muted-foreground">
            {t('orContinueWith', 'Or continue with')}
          </span>
        </div>
      </div>

      {/* OIDC login buttons */}
      <div className="space-y-2">
        {oidcProviders.map((provider) => (
          <Button
            type="button"
            variant="outline"
            key={provider.id}
            onClick={() => handleClick(provider)}
            disabled={loading !== null}
            className="h-auto min-h-9 w-full gap-2 whitespace-normal"
          >
            {provider.icon_url ? (
              <img src={provider.icon_url} alt="" className="h-5 w-5 shrink-0" />
            ) : (
              (() => {
                const Icon = protocolIcons[provider.protocol] || Key;
                return <Icon className="h-5 w-5 shrink-0" aria-hidden="true" />;
              })()
            )}
            <span className="min-w-0 wrap-break-word">
              {loading === provider.id
                ? t('redirecting', 'Redirecting…')
                : t('signInWith', 'Sign in with {{name}}', { name: provider.name })}
            </span>
          </Button>
        ))}
      </div>

      {/* LDAP · inline form */}
      {ldapProviders.length > 0 && !ldapProvider && (
        <div className="mt-2 space-y-2">
          {ldapProviders.map((provider) => (
            <Button
              type="button"
              variant="outline"
              key={provider.id}
              onClick={() => handleClick(provider)}
              className="h-auto min-h-9 w-full gap-2 whitespace-normal"
            >
              <FolderOpen className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span className="min-w-0 wrap-break-word">{t('signInWith', 'Sign in with {{name}}', { name: provider.name })}</span>
            </Button>
          ))}
        </div>
      )}

      {/* LDAP credentials form */}
      {ldapProvider && (
        <form
          className="mt-3 space-y-2 rounded-md border border-border p-3"
          onSubmit={(e) => { e.preventDefault(); void handleLDAP(); }}
        >
          <p className="text-sm font-medium text-foreground">
            {t('ldapSignIn', 'Sign in with {{name}}', { name: ldapProvider.name })}
          </p>
          <Input aria-label={t('username', 'Username')}
            autoComplete="username"
            type="text"
            placeholder={t('username', 'Username')}
            value={ldapCreds.username}
            onChange={(e) => setLdapCreds({ ...ldapCreds, username: e.target.value })}
          />
          <Input aria-label={t('password', 'Password')}
            type="password"
            autoComplete="current-password"
            placeholder={t('password', 'Password')}
            value={ldapCreds.password}
            onChange={(e) => setLdapCreds({ ...ldapCreds, password: e.target.value })}
          />
          <div className="flex gap-2">
            <Button
              type="submit"
              disabled={loading !== null || !ldapCreds.username || !ldapCreds.password}
              className="flex-1"
            >
              {loading === ldapProvider.id ? t('signingIn', 'Signing in…') : t('signIn', 'Sign in')}
            </Button>
            <Button type="button" variant="outline" onClick={() => setLdapProvider(null)}>
              {t('cancel', 'Cancel')}
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}

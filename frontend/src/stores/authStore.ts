// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import type { SiteAccess } from '@/lib/siteAccess';
import { create } from 'zustand';
import { devtools, persist } from 'zustand/middleware';
import { immer } from 'zustand/middleware/immer';
import { api, getCookie, getApiErrorMessage } from '../lib/api';
import { dropOpenRenewal, renewSession } from '../lib/api/client';
import { isSessionUnknown, parseApiError } from '../lib/api/errors';
import { AxiosError } from 'axios';
import { demoUser } from '@/demo/identity';
import { isDemoMode } from '@/demo/mode';
import { forgetEdits } from '@/lib/unsavedEdits';

/**
 * Mirror the backend CurrentUser.has_permission wildcard semantics so the UI
 * never hides a control the backend would actually allow. A user granted a
 * resource wildcard ("device:*", "network:*", "cameras.*", …) must satisfy a
 * specific check ("device:update", "cameras.view"): exact + colon-wildcard +
 * dot-wildcard, matching backend/app/core/dependencies.py. Previously these
 * helpers only did exact match, so e.g. admin, which holds "device:*",
 * "network:*", "firewall.*", was locked out of pages gated on the specific
 * permission string.
 */
function permGranted(perms: string[], permission: string): boolean {
  if (perms.includes('*') || perms.includes(permission)) return true;
  const colon = permission.split(':');
  if (colon.length === 2 && perms.includes(`${colon[0]}:*`)) return true;
  const dot = permission.split('.');
  if (dot.length === 2 && perms.includes(`${dot[0]}.*`)) return true;
  return false;
}

// Types
export interface User {
  id: string;
  email: string;
  first_name: string;
  last_name: string;
  username: string;
  full_name: string | null;
  role: string;
  organization_id: string | null;
  is_active: boolean;
  is_superuser: boolean;
  is_org_admin: boolean;
  mfa_enabled: boolean;
  /** False for an account that signs in only through SSO. Not told by every server. */
  has_local_password?: boolean;
  permissions: string[];
  roles: string[];
  /** The level at each of the sites the account is limited to; null when it is not limited. From 27.01.0-beta.3 on. */
  site_access?: SiteAccess;
}

/**
 * Normalize a raw user object from the API.
 *
 * The backend `/auth/me` now returns `permissions`, `is_superuser`, and
 * `is_org_admin` directly. We trust those values and only fall back to
 * role-based derivation for backward compatibility with cached/stale data.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function normalizeUser(raw: any): User {
  const role: string = raw.role ?? 'viewer';

  // Trust backend-provided flags; fall back to role derivation for stale cache
  const isSuperuser: boolean = raw.is_superuser ?? (role === 'super_admin');
  const isOrgAdmin: boolean = raw.is_org_admin ?? ['org_admin', 'admin', 'super_admin'].includes(role);

  // Trust backend-provided permissions (populated by /auth/me)
  const permissions: string[] = raw.permissions ?? [];

  // Derive first_name / last_name from full_name if not provided
  const fullName = raw.full_name ?? '';
  const [firstName = '', ...rest] = fullName.split(' ');
  const lastName = rest.join(' ');

  return {
    ...raw,
    first_name: raw.first_name ?? firstName,
    last_name: raw.last_name ?? lastName,
    permissions,
    roles: raw.roles ?? (role ? [role] : []),
    is_superuser: isSuperuser,
    is_org_admin: isOrgAdmin,
    is_active: raw.is_active ?? true,
    mfa_enabled: raw.mfa_enabled ?? false,
  };
}

export interface LoginCredentials {
  login: string;
  password: string;
  /** Opt into a longer-lived ("remember me") session — sent as remember_me. */
  rememberMe?: boolean;
}

export interface RegisterData {
  email: string;
  password: string;
  first_name: string;
  last_name: string;
  organization_name?: string;
}

export interface MfaVerifyData {
  mfa_token: string;
  code: string;
}

export interface AuthState {
  // State
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  _isHydrated: boolean;
  _isAuthInitialized: boolean;
  /** Set while the server does not say who is signed in (busy, restarting); the page asks again at `retryAt`. */
  sessionWait: { message: string; retryAt: number } | null;
  /** What the sign-in page says about the end of the last sign-in. */
  endedNotice: 'sessionEnded' | 'serverNotTold' | null;
  error: string | null;
  mfaPending: boolean;
  mfaToken: string | null;

  // Actions
  login: (credentials: LoginCredentials) => Promise<{ success: boolean; mfaRequired?: boolean }>;
  verifyMfa: (data: MfaVerifyData) => Promise<boolean>;
  register: (data: RegisterData) => Promise<boolean>;
  logout: () => Promise<void>;
  /** False only when the session is over, not when the server gave no answer. */
  refreshSession: () => Promise<boolean>;
  fetchCurrentUser: () => Promise<void>;
  clearError: () => void;
  loginWithSSO: (accessToken?: string, refreshToken?: string, user?: User | null) => Promise<void>;
  // Set MFA pending state from an external flow (e.g. SSO callback that
  // returned require_mfa instead of an access token). The LoginPage's
  // inline MFA form picks this up via `mfaPending` and continues with
  // /auth/login/mfa.
  setMfaPending: (mfaToken: string) => void;

  // Permission helpers
  hasPermission: (permission: string) => boolean;
  hasAnyPermission: (...permissions: string[]) => boolean;
  hasAllPermissions: (...permissions: string[]) => boolean;
}

/** Somebody who signs out goes away from the screen: a server that does not answer must not keep the page open. */
const LOGOUT_ANSWER_MS = 5_000;

export const useAuthStore = create<AuthState>()(
  devtools(
    persist(
      immer((set, get) => ({
        // Initial state
        user: null,
        isAuthenticated: false,
        isLoading: false,
        _isHydrated: false,
        _isAuthInitialized: false,
        sessionWait: null,
        endedNotice: null,
        error: null,
        mfaPending: false,
        mfaToken: null,

        // Login action
        login: async (credentials: LoginCredentials) => {
          set((state) => {
            state.isLoading = true;
            state.error = null;
            state.endedNotice = null;
            state.mfaPending = false;
            state.mfaToken = null;
          });

          try {
            const response = await api.post('/auth/login', {
              login: credentials.login,
              password: credentials.password,
              remember_me: credentials.rememberMe ?? false,
            });

            const data = response.data;

            // Check if MFA is required
            if (data.require_mfa) {
              set((state) => {
                state.isLoading = false;
                state.mfaPending = true;
                state.mfaToken = data.mfa_token;
              });
              return { success: true, mfaRequired: true };
            }

            // NOTE: this used to also read `data.force_password_change` and
            // drive a `/change-password` redirect guard. Nothing could ever set
            // it: /auth/login declares response_model=BrowserAuthResponse, a
            // response_model is a whitelist that DROPS undeclared keys, and no
            // backend code or User column produced the flag in the first place.
            // So the guard read `undefined` on every login in every release.
            // Removed rather than half-wired -- forcing a password change needs
            // a User column, a migration and an admin path to set it, and until
            // those exist a store field here only makes rotation look enforced.

            // Cookies are set automatically by the backend response.
            // We only need to track auth state in the store.
            set((state) => {
              state.isAuthenticated = true;
              state.isLoading = false;
            });

            // Fetch user profile if not included in login response
            let user = data.user;
            if (!user) {
              try {
                const meResponse = await api.get('/auth/me');
                user = meResponse.data;
                set((state) => {
                  state.user = normalizeUser(user);
                });
              } catch (error: unknown) {
                // Signed in, but without the account every page would say "Access denied".
                if (isSessionUnknown(error)) askAgainWhoIsSignedIn();
              }
            } else {
              set((state) => {
                state.user = normalizeUser(user);
              });
            }

            return { success: true };
          } catch (error: unknown) {
            const axiosErr = error as AxiosError<{ detail?: string; error?: { message?: string } }>;
            if (import.meta.env.DEV) {
              // Log only the status code, response body can include
              // mfa_token, hints, or other fields that the DevTools
              // console then captures (recordable in browser session
              // replays).
              console.error('Login error:', axiosErr.response?.status);
            }
            // No text of our own: a proxy that cannot reach the server says nothing about the login, and the shared texts are translated.
            const message = getApiErrorMessage(error);
            set((state) => {
              state.isLoading = false;
              state.error = message;
            });
            return { success: false };
          }
        },

        // Verify MFA code
        verifyMfa: async (data: MfaVerifyData) => {
          set((state) => {
            state.isLoading = true;
            state.error = null;
          });

          try {
            await api.post('/auth/login/mfa', {
              mfa_token: data.mfa_token,
              code: data.code,
            });

            // Cookies set automatically by backend response
            set((state) => {
              state.isAuthenticated = true;
              state.isLoading = false;
              state.mfaPending = false;
              state.mfaToken = null;
            });

            // Fetch user profile after MFA
            try {
              const userResponse = await api.get('/auth/me');
              set((state) => {
                state.user = normalizeUser(userResponse.data);
              });
            } catch (error: unknown) {
              if (isSessionUnknown(error)) askAgainWhoIsSignedIn();
            }

            return true;
          } catch (error: unknown) {
            const message = getApiErrorMessage(error);
            set((state) => {
              state.isLoading = false;
              state.error = message;
            });
            return false;
          }
        },

        // Register new user
        register: async (data: RegisterData) => {
          set((state) => {
            state.isLoading = true;
            state.error = null;
          });

          try {
            await api.post('/auth/register', data);

            set((state) => {
              state.isLoading = false;
            });

            return true;
          } catch (error: unknown) {
            const message = getApiErrorMessage(error);
            set((state) => {
              state.isLoading = false;
              state.error = message;
            });
            return false;
          }
        },

        // Logout
        logout: async () => {
          if (isDemoMode) {
            if (typeof window !== 'undefined') {
              window.dispatchEvent(new CustomEvent('freesdn-demo-write-blocked'));
            }
            set((state) => {
              state.user = normalizeUser(demoUser);
              state.isAuthenticated = true;
              state.isLoading = false;
              state.mfaPending = false;
              state.mfaToken = null;
            });
            return;
          }

          let told = true;
          // The question whose cookies these are and a renewal can go before it, and have no limit of their own. What
          // is still under way then is not sent any more: it could sign out the next person.
          const limit = new AbortController();
          let timer: ReturnType<typeof setTimeout> | undefined;
          try {
            // Call logout endpoint to invalidate session + clear cookies
            await Promise.race([
              api.post('/auth/logout', undefined, { signal: limit.signal }),
              new Promise((_, reject) => {
                timer = setTimeout(() => {
                  reject(new AxiosError('No answer', AxiosError.ECONNABORTED));
                  limit.abort();
                }, LOGOUT_ANSWER_MS);
              }),
            ]);
          } catch (error: unknown) {
            const { kind, status } = parseApiError(error);
            // The cookies are those of another person by now. The page is being loaded again for them.
            if (kind === 'cancelled') return;
            told = status === 401; // ended already
            // The server could not end the session, and only it can take its cookies away. Without this one the page
            // asks for a sign-in: the next person at this computer had only to load it again to be signed in.
            if (!told) {
              dropOpenRenewal();
              document.cookie = 'freesdn_csrf=; path=/; max-age=0';
            }
          } finally {
            clearTimeout(timer);
          }

          // Clear local state
          set((state) => {
            state.user = null;
            state.isAuthenticated = false;
            state.endedNotice = told ? null : 'serverNotTold';
            state.mfaPending = false;
            state.mfaToken = null;
          });

          // Clear persisted state (removes the 'auth-store' entry in localStorage)
          try {
            useAuthStore.persist.clearStorage();
          } catch {
            // Ignore · persist middleware may not be ready
          }

          // Drop ALL cached query data so the next user on a shared browser can't
          // briefly see the previous user's Connections / device lists / run
          // payloads (query keys are not principal-scoped). Lazy import avoids a
          // circular dependency at module load.
          try {
            (await import('@/lib/queryClient')).forgetPerson();
          } catch {
            // Ignore · cache clear is best-effort
          }

          // Clean up legacy localStorage tokens if they exist (migration)
          try {
            localStorage.removeItem('access_token');
            localStorage.removeItem('refresh_token');
          } catch {
            // Ignore · may not be available
          }
          sessionStorage.removeItem('sso_protocol');
          sessionStorage.removeItem('sso_state');
        },

        // Refresh session
        refreshSession: async () => {
          if (isDemoMode) {
            set((state) => {
              state.user = normalizeUser(demoUser);
              state.isAuthenticated = true;
            });
            return true;
          }

          // Check if we have a CSRF cookie · indicates an active session
          const hasCsrf = !!getCookie('freesdn_csrf');
          if (!hasCsrf) {
            return false;
          }

          try {
            await renewSession();

            set((state) => {
              state.isAuthenticated = true;
            });

            return true;
          } catch (error: unknown) {
            if (isSessionUnknown(error)) return true;
            await sessionIsOver();
            return false;
          }
        },

        // Fetch current user
        fetchCurrentUser: async () => {
          try {
            const response = await api.get('/auth/me');

            set((state) => {
              state.user = normalizeUser(response.data);
            });
          } catch (error: unknown) {
            const axiosErr = error as AxiosError;
            if (axiosErr.response?.status === 401) {
              await sessionIsOver();
            }
          }
        },

        // Clear error
        clearError: () => {
          set((state) => {
            state.error = null;
          });
        },

        // Permission helpers
        hasPermission: (permission: string) => {
          const user = get().user;
          if (!user) return false;
          if (user.is_superuser) return true;
          return permGranted(user.permissions ?? [], permission);
        },

        hasAnyPermission: (...permissions: string[]) => {
          const user = get().user;
          if (!user) return false;
          if (user.is_superuser) return true;
          const perms = user.permissions ?? [];
          return permissions.some((p) => permGranted(perms, p));
        },

        hasAllPermissions: (...permissions: string[]) => {
          const user = get().user;
          if (!user) return false;
          if (user.is_superuser) return true;
          const perms = user.permissions ?? [];
          return permissions.every((p) => permGranted(perms, p));
        },

        // Set MFA pending from SSO callback. The provider
        // returned require_mfa=true + mfa_token instead of access_token;
        // /login will pick this up via mfaPending and complete the
        // challenge via verifyMfa().
        setMfaPending: (mfaToken: string) => {
          set((state) => {
            state.isAuthenticated = false;
            state.isLoading = false;
            state.error = null;
            state.mfaPending = true;
            state.mfaToken = mfaToken;
          });
        },

        // SSO login · cookies already set by SSO callback response
        loginWithSSO: async (_accessToken?: string, _refreshToken?: string, user?: User | null) => {
          set((state) => {
            state.isAuthenticated = true;
            state.isLoading = false;
            state.error = null;
            state.endedNotice = null;
            state.mfaPending = false;
            state.mfaToken = null;
          });

          if (user) {
            set((state) => { state.user = normalizeUser(user); });
          } else {
            // Fetch user profile
            try {
              const meResponse = await api.get('/auth/me');
              set((state) => { state.user = normalizeUser(meResponse.data); });
            } catch (error: unknown) {
              if (isSessionUnknown(error)) askAgainWhoIsSignedIn();
            }
          }
        },
      })),
      {
        name: 'auth-store',
        // SECURITY: Do NOT persist the user object or any permissions/role
        // fields to localStorage. An XSS flaw would otherwise expose role,
        // is_superuser, and permissions to the attacker. The authoritative
        // user profile is re-fetched from /auth/me during useInitAuth(), so
        // only a minimal UX hint is persisted here.
        partialize: (state) => ({
          isAuthenticated: state.isAuthenticated,
        }),
        onRehydrateStorage: () => (state) => {
          if (state) {
            state._isHydrated = true;
          }
        },
      }
    ),
    { name: 'auth-store', enabled: import.meta.env.DEV }
  )
);

/** Waiting times after the first, second, ... try without an answer, in seconds. A `Retry-After` goes first. */
const SESSION_RETRY_SECONDS = [2, 5, 10, 20, 30];

let sessionCheck: Promise<void> | null = null;
let askNow: (() => void) | null = null;

/**
 * Ask the server who is signed in until it says so. An expired access token is renewed by the API client on the way.
 * Only a "no" ends the session: a 429 or a server that restarts used to show the sign-in page (E1220).
 */
export function checkSession(): Promise<void> {
  sessionCheck ??= (async () => {
    for (let tries = 0; ; tries++) {
      try {
        const response = await api.get('/auth/me');
        if (useAuthStore.getState()._isAuthInitialized) return;
        useAuthStore.setState({
          user: normalizeUser(response.data),
          isAuthenticated: true,
          _isAuthInitialized: true,
          sessionWait: null,
        });
        return;
      } catch (error: unknown) {
        // Settled in the meantime: the person chose to sign in again.
        if (useAuthStore.getState()._isAuthInitialized) return;
        if (!isSessionUnknown(error)) {
          endSessionCheck();
          return;
        }
        const { message, retryAfter } = parseApiError(error);
        const seconds = Math.min(60, Math.max(1, retryAfter ?? SESSION_RETRY_SECONDS[Math.min(tries, SESSION_RETRY_SECONDS.length - 1)]));
        useAuthStore.setState({ sessionWait: { message, retryAt: Date.now() + seconds * 1000 } });
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, seconds * 1000);
          askNow = () => { clearTimeout(timer); resolve(); };
        });
        askNow = null;
        if (useAuthStore.getState()._isAuthInitialized) return;
      }
    }
  })().finally(() => { sessionCheck = null; });
  return sessionCheck;
}

/**
 * The server says that the sign-in is over. The sign-in page opens and says so. A browser that is opened again after a
 * long time had no page open, so there is no text to speak of.
 *
 * It does not ask the server to sign out: the cookies can be the new ones of another tab, whose sign-in is good.
 */
export async function sessionIsOver(): Promise<void> {
  const { user, isAuthenticated } = useAuthStore.getState();
  // Every request that was under way hears it. The first one has done all of this.
  if (!user && !isAuthenticated) return;
  forgetEdits();
  useAuthStore.setState({ user: null, isAuthenticated: false, endedNotice: user ? 'sessionEnded' : null });
  // Drop ALL cached query data, exactly as the explicit logout path does. Query keys are not principal-scoped, so
  // leaving the cache behind means the next user on a shared browser is served the previous user's device lists,
  // connections and run payloads until each query refetches. Lazy import avoids a circular dependency at module load.
  try {
    (await import('@/lib/queryClient')).forgetPerson();
  } catch {
    // Ignore - cache clear is best-effort
  }
}

/** Do not wait for the next try. */
export function retrySessionCheck(): void {
  askNow?.();
}

/** Stop asking and show the sign-in page. */
export function endSessionCheck(): void {
  useAuthStore.setState({ user: null, isAuthenticated: false, _isAuthInitialized: true, sessionWait: null });
  askNow?.();
}

/** Right after a sign-in: the pages wait until the server has told the account. */
function askAgainWhoIsSignedIn(): void {
  useAuthStore.setState({ _isAuthInitialized: false });
  void checkSession();
}

// Export a hook to initialize auth on app load.
// Validates persisted tokens against the backend and sets _isAuthInitialized
// so ProtectedRoute / LoginPage can wait before making routing decisions.
export const useInitAuth = () => {
  const initAuth = useCallback(async () => {
    // Guard: only run once
    if (useAuthStore.getState()._isAuthInitialized) return;

    if (isDemoMode) {
      useAuthStore.setState({
        user: normalizeUser(demoUser),
        isAuthenticated: true,
        _isAuthInitialized: true,
      });
      return;
    }

    // Check if we have a CSRF cookie · indicates an active cookie session
    const hasCsrf = !!getCookie('freesdn_csrf');

    if (!hasCsrf) {
      // No session cookies · definitely not authenticated
      useAuthStore.setState({
        isAuthenticated: false,
        _isAuthInitialized: true,
      });
      return;
    }

    // We have cookies. Verify them against the backend.
    await checkSession();
  }, []);

  return { initAuth };
};

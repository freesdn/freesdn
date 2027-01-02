// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '@/lib/api';
import { parseApiError } from '@/lib/api/errors';
import { useAuthStore } from '@/stores/authStore';

/**
 * What the server has ended every session of the account for, this one included. Or this sign-in ran out, or the server
 * did not answer when the person signed out.
 */
const NOTICES = ['passwordChanged', 'mfaEnabled', 'mfaDisabled', 'tooManyWrong', 'sessionEnded', 'serverNotTold'] as const;
export type SignInNotice = (typeof NOTICES)[number];

/** The notice the sign-in page was opened with, from its router state. */
export function signInNotice(state: unknown): SignInNotice | null {
  const notice = (state as { notice?: unknown } | null)?.notice;
  return NOTICES.find((known) => known === notice) ?? null;
}

/** Ends the session here as well, and opens the sign-in page with the reason. */
export function useSignInAgain() {
  const navigate = useNavigate();
  const logout = useAuthStore((state) => state.logout);
  return useCallback(
    async (notice: SignInNotice) => {
      await logout();
      navigate('/login', { replace: true, state: { notice } });
    },
    [logout, navigate],
  );
}

/**
 * True when the server has ended this session because of a refused password or code: after ten wrong passwords, or five
 * wrong codes, it ends every session of the account and answers 429 (from 27.01.0-beta.4 on). The limit on requests
 * answers 429 as well and ends nothing, so the session itself is asked.
 */
export async function endedByWrongProof(error: unknown): Promise<boolean> {
  if (parseApiError(error).status !== 429) return false;
  try {
    await api.get('/auth/me');
    return false;
  } catch (now) {
    // The client signs out by itself when the session cannot be renewed.
    return parseApiError(now).status === 401 || !useAuthStore.getState().isAuthenticated;
  }
}

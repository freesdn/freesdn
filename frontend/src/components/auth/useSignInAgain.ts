// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuthStore } from '@/stores/authStore';

/** Changes after which the server has ended every session of the account, this one included. */
const NOTICES = ['passwordChanged', 'mfaEnabled', 'mfaDisabled'] as const;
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

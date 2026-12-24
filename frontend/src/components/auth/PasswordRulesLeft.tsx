// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { passwordRulesLeft } from '@/lib/passwordRules';

/** Below a new password, once something is typed: the rules it does not meet yet. */
export function PasswordRulesLeft({ password }: { password: string }) {
  const { t } = useTranslation('common');
  const left = password ? passwordRulesLeft(password) : [];
  if (left.length === 0) return null;
  return (
    <ul className="list-disc pl-4 text-xs text-destructive">
      {left.map((rule) => <li key={rule}>{t(`UserProfile.passwordRules.${rule}`)}</li>)}
    </ul>
  );
}

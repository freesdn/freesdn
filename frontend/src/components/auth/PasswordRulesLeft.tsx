// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { passwordRulesLeft } from '@/lib/passwordRules';

/** Below a new password, once something is typed: the rules it does not meet yet. */
/** `id` is for the field's `aria-describedby`: the rules are read out with the field that they are about. */
export function PasswordRulesLeft({ password, id }: { password: string; id: string }) {
  const { t } = useTranslation('common');
  const left = password ? passwordRulesLeft(password) : [];
  if (left.length === 0) return null;
  return (
    <ul id={id} className="list-disc pl-4 text-xs text-destructive">
      {left.map((rule) => <li key={rule}>{t(`UserProfile.passwordRules.${rule}`)}</li>)}
    </ul>
  );
}

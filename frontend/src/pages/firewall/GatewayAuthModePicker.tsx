// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Choice between a vendor's credential sets (today only pfSense has two: an
 * API key alone, or a local user's username and password). Renders nothing
 * for a vendor with a single set.
 */

import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import type { GatewayAuthMode } from './gatewayCredentials';

interface GatewayAuthModePickerProps {
  vendor: string;
  modes: GatewayAuthMode[];
  value: GatewayAuthMode | null;
  onChange: (mode: GatewayAuthMode) => void;
}

export function GatewayAuthModePicker({ vendor, modes, value, onChange }: GatewayAuthModePickerProps) {
  const { t } = useTranslation('firewall');
  const labelId = useId();
  if (modes.length < 2) return null;
  const hint = value ? t(`GatewayCredentials.hint.${vendor}.${value}`, { defaultValue: '' }) : '';
  return (
    <div className="grid gap-2">
      <span id={labelId} className="text-sm font-medium leading-tight">
        {t('GatewayCredentials.mode.label')}
      </span>
      <div role="radiogroup" aria-labelledby={labelId} className="inline-flex w-fit gap-1 rounded-md border p-0.5">
        {modes.map((mode) => (
          <button
            key={mode}
            type="button"
            role="radio"
            aria-checked={value === mode}
            onClick={() => onChange(mode)}
            className={cn(
              'rounded-sm px-3 py-1.5 text-sm transition-colors',
              value === mode
                ? 'bg-primary text-primary-foreground'
                : 'text-muted-foreground hover:bg-muted hover:text-foreground',
            )}
          >
            {t(`GatewayCredentials.mode.${mode}`)}
          </button>
        ))}
      </div>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

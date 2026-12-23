// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { CopyButton } from '@/components/ui/copy-button';
import { AGENT_PLATFORMS, registerCommand, type RegisterOptions } from './installCommands';

/** Said wherever a register command is shown: the agent refuses a plain http:// server. */
export function AgentHttpsNote() {
  const { t } = useTranslation('agents');
  if (window.location.protocol !== 'http:') return null;
  return (
    <p className="flex items-start gap-1.5 text-xs text-warning">
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>{t('RegisterCommands.httpNote')}</span>
    </p>
  );
}

/** How to register an agent: the command to run on its machine, one per platform. */
export function AgentRegisterCommands(options: RegisterOptions) {
  const { t } = useTranslation('agents');
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        {t('RegisterCommands.intro')}{' '}
        <Link to="/agents/downloads" className="text-primary underline">{t('RegisterCommands.downloadLink')}</Link>
      </p>
      <AgentHttpsNote />
      {AGENT_PLATFORMS.map(({ id, label }) => {
        const command = registerCommand(id, options);
        return (
          <div key={id}>
            <div className="text-sm font-medium">{label}</div>
            <div className="mt-1 flex items-start gap-2">
              <code className="min-w-0 flex-1 break-words rounded bg-muted p-2 font-mono text-xs">{command}</code>
              <CopyButton value={command} className="shrink-0" aria-label={t('RegisterCommands.copy', { platform: label })} />
            </div>
          </div>
        );
      })}
      <p className="text-sm text-muted-foreground">{t('RegisterCommands.after')}</p>
    </div>
  );
}

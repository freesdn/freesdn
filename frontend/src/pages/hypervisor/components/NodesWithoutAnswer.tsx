// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { AlertTriangle } from 'lucide-react';
import type { UseQueryResult } from '@tanstack/react-query';
import type { HypervisorNode } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { getApiErrorMessage } from '@/lib/api/errors';

/** The reads of a tab that asks every node, sorted by whether the node answered. */
export function nodeAnswers(nodes: HypervisorNode[], reads: UseQueryResult<unknown>[]) {
  const failed = nodes.flatMap((n, i) => (reads[i]?.isError ? [{ node: n.node, error: reads[i].error }] : []));
  return {
    failed,
    answered: nodes.length - failed.length,
    noneAnswered: nodes.length > 0 && failed.length === nodes.length,
    retry: () => reads.forEach((read) => { if (read.isError) void read.refetch(); }),
  };
}

/** Names the nodes a tab has no answer from, so what it shows is not taken for the whole cluster. */
export function NodesWithoutAnswer({ failed, onRetry }: { failed: { node: string; error: unknown }[]; onRetry: () => void }) {
  const { t } = useTranslation('hypervisor');
  if (failed.length === 0) return null;
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">
      <AlertTriangle className="h-4 w-4 shrink-0 text-warning" />
      <div className="min-w-0 flex-1">
        <p>{t('NodesWithoutAnswer.message', { nodes: failed.map((f) => f.node).join(', ') })}</p>
        <p className="text-xs text-muted-foreground break-words">{getApiErrorMessage(failed[0].error)}</p>
      </div>
      <Button variant="outline" size="sm" onClick={onRetry}>{t('common:tryAgain')}</Button>
    </div>
  );
}

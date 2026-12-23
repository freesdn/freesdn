// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Setup Wizard: Access Mode Step
 *
 * Lets a new install opt into read-only ("Monitor only") up front,
 * before any controllers are added. "Monitor only" is switched on here, and
 * the wizard goes on only when the server says it is in force: the next step
 * adds devices. "Manage" sends nothing. Read-only mode that is already on
 * (ADAPTER_READ_ONLY on the server, or an earlier choice) is never switched
 * off from the wizard.
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { getApiErrorMessage, systemApi } from '@/lib/api';
import { ADAPTER_READ_ONLY_QUERY_KEY } from '@/pages/settings/AccessSettingsTab';
import { asClause } from '@/lib/statusText';
import { useSetupStore, type AccessMode } from '@/stores/setupStore';
import { useUIStore } from '@/stores';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import {
  Pencil,
  Eye,
  CheckCircle2,
  ChevronRight,
  ChevronLeft,
  Loader2,
} from 'lucide-react';

interface AccessModeStepProps {
  onNext: () => void;
  onPrevious: () => void;
}

const MODE_ICONS: Record<AccessMode, React.ElementType> = {
  manage: Pencil,
  monitor: Eye,
};

export function AccessModeStep({ onNext, onPrevious }: AccessModeStepProps) {
  const { t } = useTranslation('setup');
  const { accessMode, setAccessMode } = useSetupStore();
  // Restore from store (e.g. after refresh); default is "manage".
  const [selected, setSelected] = useState<AccessMode>(accessMode || 'manage');

  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const queryClient = useQueryClient();
  const setReadOnlyMode = useUIStore((state) => state.setReadOnlyMode);

  const modeQuery = useQuery({
    queryKey: ADAPTER_READ_ONLY_QUERY_KEY,
    queryFn: async () => (await systemApi.getAdapterReadOnly()).data,
    staleTime: 0,
    retry: false,
  });
  const alreadyReadOnly = modeQuery.data?.read_only === true;
  const byEnvironment = alreadyReadOnly && modeQuery.data?.can_disable === false;
  const effective: AccessMode = alreadyReadOnly ? 'monitor' : selected;

  const select = (mode: AccessMode) => {
    if (applying || (mode === 'manage' && alreadyReadOnly)) return;
    setError(null);
    setSelected(mode);
  };

  const handleSubmit = async () => {
    if (effective === 'monitor' && !alreadyReadOnly) {
      setApplying(true);
      setError(null);
      try {
        const { data } = await systemApi.setAdapterReadOnly(true);
        if (data?.read_only !== true) {
          setError(t('AccessModeStep.errors.notInForce'));
          return;
        }
        queryClient.setQueryData(ADAPTER_READ_ONLY_QUERY_KEY, data);
        setReadOnlyMode(true);
      } catch (err: unknown) {
        setError(
          t('AccessModeStep.errors.notApplied', {
            error: asClause(getApiErrorMessage(err, t('AccessModeStep.errors.noAnswer'))),
          }),
        );
        // The answer may have been lost after the switch was saved.
        void modeQuery.refetch();
        return;
      } finally {
        setApplying(false);
      }
    }
    setAccessMode(effective);
    onNext();
  };

  const modes: AccessMode[] = ['manage', 'monitor'];

  return (
    <div className="flex flex-col min-h-full">
      <div className="flex-1 space-y-6">
        <div>
          <h1 className="text-2xl font-bold">{t('AccessModeStep.title')}</h1>
          <p className="text-muted-foreground mt-1">
            {t('AccessModeStep.subtitle')}
          </p>
        </div>

        <div role="radiogroup" aria-label={t('AccessModeStep.title')} className="space-y-4">
          {modes.map((mode) => {
            const Icon = MODE_ICONS[mode];
            const isSelected = effective === mode;
            const isLocked = mode === 'manage' && alreadyReadOnly;
            return (
              <Card
                key={mode}
                role="radio"
                aria-checked={isSelected}
                aria-disabled={isLocked || applying}
                aria-label={t(`AccessModeStep.modes.${mode}.title`)}
                aria-describedby={`access-mode-${mode}`}
                tabIndex={isLocked ? -1 : 0}
                onClick={() => select(mode)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    select(mode);
                  }
                }}
                className={cn(
                  'transition-colors',
                  isLocked ? 'cursor-not-allowed opacity-60' : 'cursor-pointer',
                  isSelected
                    ? 'border-primary ring-1 ring-primary bg-primary/5'
                    : 'border-border hover:border-accent',
                )}
              >
                <CardContent noOffset className="flex items-start gap-4 p-4">
                  <div
                    className={cn(
                      'flex h-10 w-10 flex-shrink-0 items-center justify-center rounded-lg',
                      isSelected ? 'bg-primary/10 text-primary' : 'bg-accent text-muted-foreground',
                    )}
                  >
                    <Icon className="h-5 w-5" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="font-medium">{t(`AccessModeStep.modes.${mode}.title`)}</p>
                      {mode === 'manage' && (
                        <span className="text-xs text-muted-foreground">
                          {t('AccessModeStep.defaultBadge')}
                        </span>
                      )}
                    </div>
                    <p id={`access-mode-${mode}`} className="text-sm text-muted-foreground mt-1">
                      {t(`AccessModeStep.modes.${mode}.description`)}
                    </p>
                  </div>
                  {isSelected && (
                    <CheckCircle2 className="h-5 w-5 flex-shrink-0 text-primary" />
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>

        {alreadyReadOnly && (
          <div className="p-3 bg-info/10 border border-info/20 rounded-lg">
            <p className="text-sm text-foreground">
              {byEnvironment
                ? t('AccessModeStep.alreadyOn.environment')
                : t('AccessModeStep.alreadyOn.setting')}
            </p>
          </div>
        )}

        {modeQuery.isError && (
          <div className="flex flex-wrap items-center gap-3 p-3 bg-warning/10 border border-warning/20 rounded-lg">
            <p className="flex-1 min-w-[12rem] text-sm text-foreground">{t('AccessModeStep.errors.checkFailed')}</p>
            <Button variant="outline" size="sm" onClick={() => void modeQuery.refetch()} disabled={modeQuery.isFetching}>
              {t('AccessModeStep.actions.retry')}
            </Button>
          </div>
        )}

        {error && !alreadyReadOnly && (
          <div role="alert" className="p-3 bg-destructive/10 border border-destructive/20 rounded-lg">
            <p className="text-destructive text-sm">{error}</p>
          </div>
        )}

        {!alreadyReadOnly && (
          <div className="p-4 bg-accent/50 rounded-lg">
            <p className="text-xs text-muted-foreground">
              {t('AccessModeStep.hint')}
            </p>
          </div>
        )}
      </div>

      <div className="sticky bottom-0 bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/80 border-t border-border/50 pt-4 pb-4 -mx-1 px-1 mt-6">
        <div className="flex justify-between">
          <Button variant="outline" onClick={onPrevious} disabled={applying}>
            <ChevronLeft className="mr-2 h-4 w-4" />
            {t('AccessModeStep.actions.previous')}
          </Button>
          <Button onClick={() => void handleSubmit()} disabled={applying || modeQuery.isPending}>
            {applying && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            {applying ? t('AccessModeStep.actions.applying') : t('AccessModeStep.actions.continue')}
            {!applying && <ChevronRight className="ml-2 h-4 w-4" />}
          </Button>
        </div>
      </div>
    </div>
  );
}

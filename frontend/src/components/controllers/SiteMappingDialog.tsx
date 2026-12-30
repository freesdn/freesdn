// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Which FreeSDN site a site of an Omada controller belongs to, for a controller that is already added.
 *
 * GET /controllers/{id}/remote-sites asks the controller for its sites; PUT /controllers/{id}/site-mappings stores the
 * whole map in FreeSDN (nothing goes to the controller). A change staged for a FreeSDN site is sent to the Omada site
 * named here, so a site without a mapping makes the server refuse the change and point to this setting.
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { AlertCircle, Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { ErrorState } from '@/components/ui/empty-state';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Skeleton } from '@/components/ui/skeleton';
import { useToast } from '@/hooks/use-toast';
import { controllersApi } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { distinctLabel } from '@/lib/distinctLabel';

const NONE = '__none__';

interface SiteMappingDialogProps {
  controllerId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function SiteMappingDialog({ controllerId, open, onOpenChange }: SiteMappingDialogProps) {
  const { t } = useTranslation(['controllers', 'common']);
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // Only what the person changed here; '' takes a mapping away.
  const [edits, setEdits] = useState<Record<string, string>>({});

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['controller-remote-sites', controllerId],
    queryFn: async () => (await controllersApi.getRemoteSites(controllerId)).data,
    enabled: open,
    staleTime: 0,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  });

  const saved = data?.current_mappings ?? {};
  const listed = (data?.remote_sites ?? []).filter((site) => site.id);
  // A mapping whose site the controller did not list stays in view: the save replaces the whole map.
  const rows = [
    ...listed.map((site) => ({ id: site.id, name: site.name || site.id, listed: true })),
    ...Object.keys(saved).filter((id) => !listed.some((site) => site.id === id)).map((id) => ({ id, name: id, listed: false })),
  ];
  const chosen = (id: string) => edits[id] ?? saved[id] ?? '';
  const changed = rows.some((row) => chosen(row.id) !== (saved[row.id] ?? ''));

  const save = useMutation({
    mutationFn: () => controllersApi.updateSiteMappings(
      controllerId,
      Object.fromEntries(rows.map((row) => [row.id, chosen(row.id)] as const).filter(([, site]) => site !== '')),
    ),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['controller-metadata', controllerId] });
      toast({
        title: t('ControllerDetailPage.siteMappings.savedTitle'),
        description: t('ControllerDetailPage.siteMappings.savedBody'),
      });
      setEdits({});
      onOpenChange(false);
    },
  });

  const close = (next: boolean) => {
    if (!next) {
      setEdits({});
      save.reset();
    }
    onOpenChange(next);
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-[560px]">
        <DialogHeader>
          <DialogTitle>{t('ControllerDetailPage.siteMappings.editTitle')}</DialogTitle>
          <DialogDescription>{t('ControllerDetailPage.siteMappings.editDescription')}</DialogDescription>
        </DialogHeader>

        {isLoading ? (
          <div className="space-y-2">{[0, 1].map((i) => <Skeleton key={i} className="h-16" />)}</div>
        ) : isError ? (
          // The server's own reason: the controller did not answer, or refused the login.
          <ErrorState error={error} onRetry={() => void refetch()} />
        ) : rows.length === 0 ? (
          <p className="py-4 text-center text-sm text-muted-foreground">{t('ControllerDetailPage.siteMappings.noSites')}</p>
        ) : (
          <div className="space-y-3">
            {rows.map((row) => {
              const value = chosen(row.id);
              const sites = data?.freesdn_sites ?? [];
              return (
                <div key={row.id} className="space-y-2 rounded-lg border p-3">
                  <Label htmlFor={`site-mapping-${row.id}`} className="wrap-anywhere">
                    {row.name}
                    {distinctLabel(row.name, row.id) && (
                      <span className="ml-2 text-xs font-normal text-muted-foreground">{row.id}</span>
                    )}
                  </Label>
                  <Select
                    value={value || NONE}
                    onValueChange={(next) => setEdits((prev) => ({ ...prev, [row.id]: next === NONE ? '' : next }))}
                    disabled={save.isPending}
                  >
                    <SelectTrigger id={`site-mapping-${row.id}`}><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value={NONE}>{t('ControllerDetailPage.siteMappings.notMapped')}</SelectItem>
                      {sites.map((site) => <SelectItem key={site.id} value={site.id}>{site.name}</SelectItem>)}
                      {value && !sites.some((site) => site.id === value) && (
                        <SelectItem value={value}>{t('ControllerDetailPage.siteMappings.unknownSite', { id: value })}</SelectItem>
                      )}
                    </SelectContent>
                  </Select>
                  {!row.listed && (
                    <p className="text-xs text-warning">{t('ControllerDetailPage.siteMappings.notListed')}</p>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {save.isError && (
          <div role="alert" className="flex gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="break-words">{getApiErrorMessage(save.error)}</span>
          </div>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={() => close(false)}>{t('common:cancel')}</Button>
          <Button onClick={() => save.mutate()} disabled={!changed || save.isPending}>
            {save.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            {t('common:save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Loader2, Plus, X } from 'lucide-react';

import { enterpriseApi, type SiteGroup } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { useToast } from '@/hooks/use-toast';
import { useMayWrite, useMayWriteAt, useSiteLimited } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { ScopeTargetSelect } from '../../components/ScopeTargetSelect';

/** The sites of one site group: which they are, add one, take one out. */
export function SiteGroupSitesDialog({ group, onClose }: { group: SiteGroup; onClose: () => void }) {
  const { t } = useTranslation('enterprise');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [siteId, setSiteId] = useState('');
  // The server's own rule for the sites of a group (enterprise.py): "write" at the site that goes in or out.
  const mayWriteAt = useMayWriteAt();
  const mayWrite = useMayWrite('config:write');
  // The server lists only the sites of a limited account: "no sites" would be wrong for a group that has others.
  const siteLimited = useSiteLimited();
  const queryKey = ['enterprise', 'site-groups', group.id, 'sites'];
  const { data: sites, isError, error: failure, refetch } = useQuery({
    queryKey,
    queryFn: async () => (await enterpriseApi.listSiteGroupSites(group.id)).data,
  });

  const failed = (title: string) => (err: unknown) =>
    toast({ variant: 'destructive', title, description: getApiErrorMessage(err, t('SiteGroupsPage.errors.unknown')) });
  const add = useMutation({
    mutationFn: (id: string) => enterpriseApi.addSiteToGroup(group.id, id),
    onSuccess: () => {
      setSiteId('');
      // Another group may have lost the site.
      return queryClient.invalidateQueries({ queryKey: ['enterprise', 'site-groups'] });
    },
    onError: failed(t('SiteGroupsPage.errors.addSite')),
  });
  const remove = useMutation({
    mutationFn: (id: string) => enterpriseApi.removeSiteFromGroup(group.id, id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey }),
    onError: failed(t('SiteGroupsPage.errors.removeSite')),
  });

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('SiteGroupsPage.members.title', { name: group.name })}</DialogTitle>
          <DialogDescription>{t('SiteGroupsPage.members.description')}</DialogDescription>
        </DialogHeader>
        {sites ? (
          <>
            {sites.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t(siteLimited ? 'SiteGroupsPage.members.noneOfYours' : 'SiteGroupsPage.members.none')}</p>
            ) : (
              <ul className="max-h-60 divide-y divide-border overflow-y-auto rounded-md border">
                {sites.map((site) => (
                  <li key={site.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                    <span className="min-w-0 break-words text-sm">{site.name}</span>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-8 w-8 shrink-0"
                      aria-label={t('SiteGroupsPage.members.remove', { name: site.name })}
                      title={t('common:remove')}
                      disabled={!mayWriteAt('config:write', site.id) || remove.isPending}
                      onClick={() => remove.mutate(site.id)}
                    >
                      {remove.isPending && remove.variables === site.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <X className="h-4 w-4" />}
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            {mayWrite && <div className="flex flex-col gap-2 sm:flex-row">
              <div className="min-w-0 flex-1">
                <ScopeTargetSelect
                  kind="site"
                  value={siteId}
                  onChange={setSiteId}
                  label={t('SiteGroupsPage.fields.site.label')}
                  exclude={sites.map((site) => site.id)}
                />
              </div>
              <Button disabled={!siteId || !mayWriteAt('config:write', siteId) || add.isPending} onClick={() => add.mutate(siteId)}>
                {add.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Plus className="mr-2 h-4 w-4" />}
                {t('SiteGroupsPage.members.add')}
              </Button>
            </div>}
          </>
        ) : isError ? (
          <ErrorState variant="compact" error={failure} message={t('SiteGroupsPage.members.loadFailed')} onRetry={() => void refetch()} />
        ) : (
          <Skeleton className="h-24 w-full" />
        )}
      </DialogContent>
    </Dialog>
  );
}

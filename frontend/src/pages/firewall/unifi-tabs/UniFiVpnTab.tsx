// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN, UniFi VPN tab
 *
 * Stages VPN-network deletes against gateway-unifi-vpn. No create: the controller needs a VPN's purpose and its
 * own type names (ipsec-vpn, openvpn-server, wireguard-server ...), and a create from a name and type is refused
 * when staged (422, lab Network 11.1.61); the form offered types the controller does not have. Made on the console.
 * UniFi models VPNs (site-to-site, client, server, Teleport, WireGuard)
 * as ``networks`` rows with a vpn-flavoured purpose, so the read lists
 * the VPN networks for context. Like the other UniFi domain tabs, writes
 * never touch the controller directly, they land as pending rows that the
 * operator applies via the Pending Changes drawer
 * (POST /gateway-unifi-vpn/{cid}/changes/...).
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, Lock, RefreshCw, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useToast } from '@/hooks/use-toast';
import { api, getApiErrorMessage } from '@/lib/api/client';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { vpnTypeLabel } from '@/lib/vpnType';

import { pollUntilFinal } from '@/lib/api/liveRead';
const enc = encodeURIComponent;

interface UniFiVpnNetwork {
  _id: string;
  name?: string;
  purpose?: string;
  vpn_type?: string;
  enabled?: boolean;
  // Note: pre-shared keys / private keys intentionally redacted by the
  // backend; not consumed here.
}

interface UniFiVpnResponse {
  controller_id: string;
  site: string;
  items: UniFiVpnNetwork[];
  fetched_at: string;
}

async function fetchVpnNetworks(controllerId: string, site: string) {
  return api.get<UniFiVpnResponse>(
    `/gateway-unifi-vpn/${enc(controllerId)}/sites/${enc(site)}/networks`,
  );
}

async function stageVpnChange(
  controllerId: string,
  feature: string,
  operation: 'create' | 'update' | 'delete',
  payload: Record<string, unknown>,
  targetId?: string,
) {
  return api.post(
    `/gateway-unifi-vpn/${enc(controllerId)}/changes/${enc(feature)}`,
    targetId ? { payload, target_id: targetId } : { payload },
    { params: { operation } },
  );
}

type VpnOp = { kind: 'delete'; targetId: string; label: string };

interface UniFiVpnTabProps {
  controllerId: string;
  site: string;
  isActive: boolean;
}

export function UniFiVpnTab({ controllerId, site, isActive }: UniFiVpnTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (adapter_unifi_vpn.py).
  const mayWrite = useMayWrite('network:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [confirm, setConfirm] = useState<VpnOp | null>(null);

  const LIST_KEY = ['unifi', 'vpn', controllerId, site] as const;

  const query = useQuery({
    queryKey: LIST_KEY,
    queryFn: () => fetchVpnNetworks(controllerId, site),
    enabled: isActive && !!controllerId,
    refetchInterval: pollUntilFinal(60_000),
  });

  const stageMut = useMutation({
    mutationFn: async (op: VpnOp) => {
      return stageVpnChange(
        controllerId,
        'unifi.vpn.delete',
        'delete',
        { site },
        op.targetId,
      );
    },
    onSuccess: (_data, vars) => {
      toast({
        title: t('UniFiVpnTab.toast.deleted.title'),
        description: vars.label,
      });
      setConfirm(null);
      queryClient.invalidateQueries({ queryKey: LIST_KEY });
    },
    onError: (err: unknown) => {
      toast({
        title: t('UniFiVpnTab.toast.stageFailed.title'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const networks = query.data?.data?.items ?? [];

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between">
        <div>
          <CardTitle className="flex items-center gap-2">
            <Lock className="h-4 w-4" /> {t('UniFiVpnTab.title')}
            <Badge variant="default">{networks.length}</Badge>
          </CardTitle>
          <p className="text-sm text-muted-foreground mt-1">
            {t('UniFiVpnTab.siteLabel')}{' '}
            <code className="font-mono">{site}</code> ·{' '}
            {t('UniFiVpnTab.description')}
          </p>
        </div>
        <Button aria-label={t('common:refresh')}
          variant="outline"
          size="sm"
          onClick={() => query.refetch()}
          disabled={query.isFetching}
        >
          {query.isFetching ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <RefreshCw className="h-4 w-4" />
          )}
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        <p role="note" className="text-xs text-muted-foreground">{t('UniFiVpnTab.createOnConsole')}</p>

        {query.isError && (
          <div className="rounded-md bg-destructive/10 border border-destructive p-3 text-sm text-destructive">
            {t('UniFiVpnTab.loadError')}{' '}
            {getApiErrorMessage(query.error, t('UniFiVpnTab.unknownError'))}
          </div>
        )}

        {query.isLoading ? (
          <div className="flex items-center justify-center py-8 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin mr-2" />{' '}
            {t('UniFiVpnTab.loading')}
          </div>
        ) : networks.length === 0 ? (
          <div className="text-center py-8 text-sm text-muted-foreground">
            {t('UniFiVpnTab.empty')}
          </div>
        ) : (
          <ul className="space-y-2">
            {networks.map((n) => {
              const label = n.name || n._id;
              return (
                <li
                  key={n._id}
                  className="flex items-center justify-between border border-border rounded-lg p-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="text-sm font-medium">{label}</div>
                    <div className="text-xs text-muted-foreground font-mono">
                      {n._id}
                      {n.vpn_type ? ` · ${vpnTypeLabel(n.vpn_type)}` : ''}
                      {n.purpose ? ` · ${n.purpose}` : ''}
                      {n.enabled === false
                        ? ` · ${t('UniFiVpnTab.status.disabled')}`
                        : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button aria-label={t('common:delete')}
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        setConfirm({
                          kind: 'delete',
                          targetId: n._id,
                          label,
                        })
                      }
                      disabled={!mayWrite || stageMut.isPending}
                      className="text-destructive hover:bg-destructive/10"
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>

      <AlertDialog
        open={!!confirm}
        onOpenChange={(open) => !open && setConfirm(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('UniFiVpnTab.dialog.deleteTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('UniFiVpnTab.dialog.stagePrefix')}{' '}
              <code className="font-mono">
                unifi.vpn.delete
              </code>{' '}
              {t('UniFiVpnTab.dialog.against')}{' '}
              <code className="font-mono">
                {confirm?.label}
              </code>
              {t('UniFiVpnTab.dialog.suffix')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t('UniFiVpnTab.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => confirm && stageMut.mutate(confirm)}
              disabled={stageMut.isPending}
            >
              {t('UniFiVpnTab.actions.stage')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}

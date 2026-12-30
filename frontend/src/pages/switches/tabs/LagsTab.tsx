// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * LagsTab · Link Aggregation Group cards for the switch detail view.
 *
 * Extracted from SwitchesPage as part of the monolith breakup. Receives all
 * data and the delete callback via props; the parent owns the dialog
 * and the mutation.
 */
import { Link2, MoreVertical, RefreshCw, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { formatSpeed } from './_formatters';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { useMayWrite } from '@/components/auth/writeAccess';
import { EmptyState } from '@/components/ui/empty-state';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';

// Local LAG shape · matches the internal type used by SwitchesPage.
export interface LagsTabLAG {
  id: string;
  name: string;
  lag_id: number;
  mode: string;
  member_ports: number[];
  lacp_mode?: string;
  lacp_timeout?: string;
  status: string;
  active_ports: number;
  aggregate_speed: number;
}

/** FreeSDN reads the LAGs of Omada switches only (get_switch_lag_groups, controller_sync.py). */
export const readsLags = (vendor?: string | null): boolean => /^(omada|tp-?link)$/i.test(vendor ?? '');

export interface LagsTabProps {
  lags: LagsTabLAG[] | undefined;
  lagsLoading: boolean;
  onDelete: (lag: LagsTabLAG) => void;
}

export function LagsTab({ lags, lagsLoading, onDelete }: LagsTabProps) {
  const { t } = useTranslation('switches');
  // The server's own rule for every change here (switches.py).
  const mayWrite = useMayWrite('network:write');
  return (
    <>
      {/* No adapter makes or changes a LAG: Omada keeps one as a mode of its ports and FreeSDN refuses both. */}
      {!!lags?.length && <p className="text-sm text-muted-foreground">{t('LagsTab.onController')}</p>}

      {lagsLoading && (
        <div className="flex items-center justify-center py-8">
          <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
        </div>
      )}

      {!lagsLoading && (!lags || lags.length === 0) && (
        <Card>
          <EmptyState
            icon={Link2}
            title={t('LagsTab.empty.title')}
            description={t('LagsTab.onController')}
          />
        </Card>
      )}

      <div className="grid gap-4">
        {lags?.map((lag) => (
          <Card key={lag.id}>
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <Link2 className="h-5 w-5" />
                  <div>
                    <CardTitle className="text-lg">{lag.name}</CardTitle>
                    <CardDescription>{t('LagsTab.card.subtitle', { lagId: lag.lag_id, mode: lag.mode.toUpperCase() })}</CardDescription>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant={lag.status === 'up' ? 'default' : 'secondary'}>
                    {statusText(t, lag.status)}
                  </Badge>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button aria-label={t('LagsTab.actions.menuFor', { name: lag.name })} variant="ghost" size="icon">
                        <MoreVertical className="h-4 w-4" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem className="text-destructive" disabled={!mayWrite} onClick={() => onDelete(lag)}>
                        <Trash2 className="mr-2 h-4 w-4" />
                        {t('LagsTab.actions.delete')}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <span className="text-muted-foreground">{t('LagsTab.fields.memberPorts')}</span>
                  <div className="font-medium">{lag.member_ports.join(', ')}</div>
                </div>
                <div>
                  <span className="text-muted-foreground">{t('LagsTab.fields.active')}</span>
                  <div className="font-medium">{lag.active_ports} / {lag.member_ports.length}</div>
                </div>
                <div>
                  <span className="text-muted-foreground">{t('LagsTab.fields.speed')}</span>
                  <div className="font-medium">{formatSpeed(lag.aggregate_speed)}</div>
                </div>
                <div>
                  <span className="text-muted-foreground">{t('LagsTab.fields.mode')}</span>
                  <div className="font-medium">{lag.mode.toUpperCase()}</div>
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </>
  );
}

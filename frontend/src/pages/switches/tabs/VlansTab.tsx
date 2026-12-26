// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * VlansTab · VLAN list view + interactive VLAN-to-port matrix
 * (untagged/tagged/excluded toggle) for the switch detail view.
 *
 * Extracted from SwitchesPage as part of the monolith breakup. The parent
 * still owns ports/VLAN data + the bulk-assignment mutation; this component
 * owns only the matrix visibility toggle and the in-flight edits map.
 */
import { distinctLabel } from '@/lib/distinctLabel';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Grid3X3, RefreshCw } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { useMayWrite } from '@/components/auth/writeAccess';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  cellState, compileVlanEdits, nextCellState, type CellState, type MatrixPort, type VlanAssignment,
} from '../vlanMatrix';

// Local Port shape · matches the internal type used by SwitchesPage. Only the
// fields read by this tab are listed.
export interface VlansTabPort extends MatrixPort {
  port_name: string;
}

export interface VlansTabSwitchVlan {
  id: string;
  vlan_id: number;
  name: string;
  description?: string;
  cidr?: string;
  /** What UniFi sends in place of `cidr`. */
  subnet?: string;
  dhcp_enabled?: boolean;
  untagged_ports: number | null;
  tagged_ports: number | null;
}

export interface VlansTabProps {
  ports: VlansTabPort[];
  switchVlans: VlansTabSwitchVlan[] | undefined;
  vlanAssignPending: boolean;
  /** Resolves to the ports that were not saved: their edits stay in the matrix. */
  onApply: (assignments: VlanAssignment[]) => Promise<number[]>;
}

export function VlansTab({ ports, switchVlans, vlanAssignPending, onApply }: VlansTabProps) {
  const { t } = useTranslation('switches');
  // The server's own rule for every change here (switches.py).
  const mayWrite = useMayWrite('network:write');
  const [vlanEdits, setVlanEdits] = useState<Map<string, CellState>>(new Map());
  const [showVlanMatrix, setShowVlanMatrix] = useState(false);
  const { assignments, cannotClear } = compileVlanEdits(ports, vlanEdits);
  const clearsTagged = ports.some((p) => p.vlan_parts);
  const portNames = (list: VlansTabPort[]) =>
    t('VlansTab.matrix.ports', { count: list.length, ports: list.map((p) => p.port_index).join(', ') });
  // Null is "not said", which is not 0 ports.
  const portCounts = (untagged: number | null, tagged: number | null) => [
    untagged != null && t('VlansTab.list.untagged', { count: untagged }),
    tagged != null && t('VlansTab.list.tagged', { count: tagged }),
  ].filter(Boolean).join(', ') || t('VlansTab.list.portsUnknown');
  const taggedAll = ports.filter((p) => p.tagged_known === 'all');
  const taggedUnknown = ports.filter((p) => p.tagged_known === null);

  const apply = async () => {
    const sent = new Set(assignments.map((a) => a.port_index));
    const refused = await onApply(assignments);
    setVlanEdits((edits) => new Map([...edits].filter(([key]) => {
      const port = Number(key.split(':')[0]);
      return !sent.has(port) || refused.includes(port);
    })));
  };

  return (
    <>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setShowVlanMatrix(!showVlanMatrix)}
          >
            <Grid3X3 className="mr-2 h-4 w-4" />
            {showVlanMatrix ? t('VlansTab.view.list') : t('VlansTab.view.matrix')}
          </Button>
        </div>
        {showVlanMatrix && vlanEdits.size > 0 && (
          <div className="flex items-center gap-2">
            <Badge variant="secondary">{t('VlansTab.matrix.changes', { count: vlanEdits.size })}</Badge>
            <Button variant="outline" size="sm" onClick={() => setVlanEdits(new Map())}>
              {t('VlansTab.actions.discard')}
            </Button>
            <Button
              size="sm"
              disabled={!mayWrite || vlanAssignPending || assignments.length === 0}
              onClick={() => { void apply(); }}
            >
              {vlanAssignPending && <RefreshCw className="mr-2 h-4 w-4 animate-spin" />}
              {t('VlansTab.actions.applyChanges')}
            </Button>
          </div>
        )}
      </div>
      {showVlanMatrix && cannotClear.length > 0 && (
        <p className="text-sm text-warning" role="status">
          {t(clearsTagged ? 'VlansTab.matrix.cannotClearUntagged' : 'VlansTab.matrix.cannotClear', {
            ports: t('VlansTab.matrix.ports', { count: cannotClear.length, ports: cannotClear.join(', ') }),
          })}
        </p>
      )}

      {!showVlanMatrix ? (
        /* VLAN list view */
        <Card>
          <CardHeader>
            <CardTitle>{t('VlansTab.list.title')}</CardTitle>
            <CardDescription>{t('VlansTab.list.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {switchVlans && switchVlans.length > 0 ? (
                switchVlans.map((vlan) => (
                  <div key={vlan.id} className="flex items-center justify-between p-3 rounded-lg border">
                    <div className="flex items-center gap-4">
                      <Badge variant="outline" className="text-lg px-3 py-1">
                        {vlan.vlan_id}
                      </Badge>
                      <div>
                        <div className="font-medium">{vlan.name}</div>
                        <div className="text-sm text-muted-foreground">
                          {portCounts(vlan.untagged_ports, vlan.tagged_ports)}
                          {(vlan.cidr || vlan.subnet) && <span className="ml-2">{'•'} {vlan.cidr || vlan.subnet}</span>}
                        </div>
                        {vlan.description && (
                          <div className="text-xs text-muted-foreground">{vlan.description}</div>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {vlan.dhcp_enabled && (
                        <Badge variant="secondary" className="text-xs">{t('VlansTab.list.dhcp')}</Badge>
                      )}
                      <Button variant="outline" size="sm" onClick={() => setShowVlanMatrix(true)}>
                        {t('VlansTab.actions.viewPorts')}
                      </Button>
                    </div>
                  </div>
                ))
              ) : (
                (() => {
                  const vlanSet = new Map<number, { untagged: number; tagged: number }>();
                  ports.forEach((p) => {
                    if (p.native_vlan === null) return;
                    if (!vlanSet.has(p.native_vlan)) vlanSet.set(p.native_vlan, { untagged: 0, tagged: 0 });
                    vlanSet.get(p.native_vlan)!.untagged++;
                    p.tagged_vlans.forEach((v) => {
                      if (!vlanSet.has(v)) vlanSet.set(v, { untagged: 0, tagged: 0 });
                      vlanSet.get(v)!.tagged++;
                    });
                  });
                  return Array.from(vlanSet.entries()).sort((a, b) => a[0] - b[0]).map(([vid, counts]) => (
                    <div key={vid} className="flex items-center justify-between p-3 rounded-lg border">
                      <div className="flex items-center gap-4">
                        <Badge variant="outline" className="text-lg px-3 py-1">{vid}</Badge>
                        <div>
                          <div className="font-medium">{vid === 1 ? t('VlansTab.list.default') : t('VlansTab.list.vlanName', { vid })}</div>
                          <div className="text-sm text-muted-foreground">
                            {portCounts(counts.untagged, counts.tagged)}
                          </div>
                        </div>
                      </div>
                      <Button variant="outline" size="sm" onClick={() => setShowVlanMatrix(true)}>{t('VlansTab.actions.viewPorts')}</Button>
                    </div>
                  ));
                })()
              )}
            </div>
          </CardContent>
        </Card>
      ) : (
        /* VLAN-to-Port Matrix */
        <Card>
          <CardHeader>
            <CardTitle>{t('VlansTab.matrix.title')}</CardTitle>
            <CardDescription>
              {t('VlansTab.matrix.toggleHint')} <Badge variant="default" className="mx-1">U</Badge> {t('VlansTab.matrix.untagged')}
              <Badge variant="secondary" className="mx-1">T</Badge> {t('VlansTab.matrix.tagged')}
              <span className="mx-1 text-muted-foreground">{t('VlansTab.matrix.emptyExcluded')}</span>
              {taggedAll.length > 0 && (
                <span className="mt-1 block">{t('VlansTab.matrix.taggedAll', { ports: portNames(taggedAll) })}</span>
              )}
              {taggedUnknown.length > 0 && (
                <span className="mt-1 block">{t('VlansTab.matrix.taggedUnknown', { ports: portNames(taggedUnknown) })}</span>
              )}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b">
                    <th className="text-left p-2 sticky left-0 bg-surface z-10 min-w-[120px]">{t('VlansTab.matrix.portColumn')}</th>
                    {(switchVlans || []).map((vlan) => (
                      <th key={vlan.vlan_id} className="p-2 text-center min-w-[60px]">
                        <div className="font-medium">{vlan.vlan_id}</div>
                        <div title={vlan.name} className="text-xs text-muted-foreground font-normal truncate max-w-[60px]">{vlan.name}</div>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {ports.map((port) => (
                    <tr key={port.port_index} className="border-b hover:bg-muted/50">
                      <td className="p-2 sticky left-0 bg-surface z-10 font-medium">
                        {t('VlansTab.matrix.portRow', { index: port.port_index })}
                        {distinctLabel(t('VlansTab.matrix.portRow', { index: port.port_index }), port.port_name) && <span className="text-muted-foreground ml-1 text-xs">({port.port_name})</span>}
                      </td>
                      {(switchVlans || []).map((vlan) => {
                        const key = `${port.port_index}:${vlan.vlan_id}`;
                        const state = vlanEdits.get(key) ?? cellState(port, vlan.vlan_id);
                        const isEdited = vlanEdits.has(key);

                        return (
                          <td key={vlan.vlan_id} className="p-1 text-center">
                            <Button
                              variant="ghost"
                              size="sm"
                              aria-label={t('VlansTab.matrix.cell', {
                                port: port.port_index,
                                vlan: vlan.vlan_id,
                                state: t(`VlansTab.matrix.${state === 'U' ? 'untagged' : state === 'T' ? 'tagged' : 'excluded'}`),
                              })}
                              // Still readable when it cannot be pressed: the cell is the information.
                              disabled={!mayWrite}
                              className={`h-8 w-12 text-xs font-bold disabled:opacity-100 ${
                                state === 'U' ? 'bg-primary text-primary-foreground hover:bg-primary/80' :
                                state === 'T' ? 'bg-secondary text-secondary-foreground hover:bg-secondary/80' :
                                'hover:bg-muted'
                              } ${isEdited ? 'ring-2 ring-orange-400' : ''}`}
                              onClick={() => {
                                const next = nextCellState(port, vlan.vlan_id, state);
                                const newEdits = new Map(vlanEdits);
                                if (next === cellState(port, vlan.vlan_id)) newEdits.delete(key);
                                else newEdits.set(key, next);
                                setVlanEdits(newEdits);
                              }}
                            >
                              {state || '-'}
                            </Button>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </>
  );
}

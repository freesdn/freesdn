// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * AdvancedTab · OUI-based VLAN assignment + CLI configuration profile
 * for the switch detail view.
 *
 * Extracted from SwitchesPage as part of the monolith breakup. Owns its own
 * UI-local state (OUI mappings, CLI profile inputs, in-flight + result blobs)
 * and calls switchesApi directly. The parent passes the switch id and a
 * toast handle.
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Plus, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useMayWrite } from '@/components/auth/writeAccess';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { switchesApi } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { jsonProblem, readJson } from '@/lib/jsonText';
import { parsePortList, refusedText } from '../vlanMatrix';

const isValidOuiPrefix = (v: string): boolean =>
  /^[0-9A-Fa-f]{2}([:\-]?[0-9A-Fa-f]{2}){2}$/.test(v); // eslint-disable-line no-useless-escape

export interface AdvancedTabProps {
  selectedSwitchId: string | undefined;
  toast: (opts: { title: string; description?: string; variant?: 'default' | 'destructive' }) => void;
}

export function AdvancedTab({ selectedSwitchId, toast }: AdvancedTabProps) {
  const { t } = useTranslation('switches');
  // The server's own rule for every change here (switches.py).
  const mayWrite = useMayWrite('network:write');

  // OUI VLAN state
  const [ouiMappings, setOuiMappings] = useState<Array<{ oui: string; vlan: number; desc: string }>>([
    { oui: '', vlan: 1, desc: '' },
  ]);
  const [ouiResult, setOuiResult] = useState<Record<string, unknown> | null>(null);
  const [ouiLoading, setOuiLoading] = useState(false);

  // CLI Profile state
  const [cliProfileName, setCliProfileName] = useState('');
  const [cliPortRange, setCliPortRange] = useState('');
  const [cliConfig, setCliConfig] = useState('{\n  "spanningTreeEnable": true,\n  "lldpMedEnable": true\n}');
  const [cliResult, setCliResult] = useState<Record<string, unknown> | null>(null);
  const [cliLoading, setCliLoading] = useState(false);
  const cliPorts = parsePortList(cliPortRange);

  const runOui = async (dryRun: boolean) => {
    if (!selectedSwitchId) return;
    setOuiLoading(true);
    try {
      const { data } = await switchesApi.applyOuiVlan(selectedSwitchId, {
        mappings: ouiMappings.filter(m => m.oui && isValidOuiPrefix(m.oui)).map(m => ({
          oui_prefix: m.oui, vlan_id: m.vlan, description: m.desc || undefined,
        })),
        dry_run: dryRun,
      });
      setOuiResult(data as unknown as Record<string, unknown>);
      const refused = refusedText(t, data);
      const changes = data.changes ?? [];
      if (dryRun) {
        // Several clients can be behind one port.
        toast({
          title: t('AdvancedTab.oui.previewToast', { count: new Set(changes.map((c) => c.port)).size }),
          ...(refused ? { description: refused } : {}),
        });
      } else {
        const done = data.applied ?? 0;
        // A server that names no ports counts the clients it wrote a port for.
        const total = data.results?.length ?? changes.length;
        toast(done < total || data.success === false
          ? { title: t('AdvancedTab.common.partlyApplied', { done, total }), description: refused || undefined, variant: 'destructive' }
          : { title: t('AdvancedTab.oui.appliedToast', { count: done }) });
      }
    } catch (err) {
      const title = t(dryRun ? 'AdvancedTab.oui.previewFailed' : 'AdvancedTab.oui.applyFailed');
      toast({ title, description: getApiErrorMessage(err, t('common:error')), variant: 'destructive' });
    }
    setOuiLoading(false);
  };

  const runCli = async () => {
    if (!selectedSwitchId || cliPorts.ports.length === 0) return;
    const problem = jsonProblem(cliConfig, 'object');
    if (problem) { toast({ title: t('AdvancedTab.cli.invalidJson'), description: problem, variant: 'destructive' }); return; }
    setCliLoading(true);
    setCliResult(null);
    try {
      const { data } = await switchesApi.applyCLIProfile(selectedSwitchId, {
        name: cliProfileName.trim(),
        port_indices: cliPorts.ports,
        config: readJson(cliConfig),
      });
      setCliResult(data as unknown as Record<string, unknown>);
      const total = cliPorts.ports.length;
      const succeeded = data.succeeded ?? 0;
      toast(succeeded < total
        ? { title: t('AdvancedTab.common.partlyApplied', { done: succeeded, total }), description: refusedText(t, data) || undefined, variant: 'destructive' }
        : { title: t('AdvancedTab.cli.appliedToast', { count: total, succeeded, total }) });
    } catch (err) {
      toast({ title: t('AdvancedTab.cli.applyFailed'), description: getApiErrorMessage(err, t('common:error')), variant: 'destructive' });
    }
    setCliLoading(false);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* OUI VLAN Assignment */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm font-medium">{t('AdvancedTab.oui.title')}</CardTitle>
          <CardDescription>{t('AdvancedTab.oui.description')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {ouiMappings.map((m, i) => (
            <div key={i} className="flex gap-2 items-end">
              <div className="flex-1 space-y-1">
                <Label className="text-xs">{t('AdvancedTab.oui.prefixLabel')}</Label>
                <Input verbatim aria-label={t('AdvancedTab.oui.prefixLabel')}
                  placeholder="AA:BB:CC"
                  value={m.oui}
                  onChange={(e) => {
                    const updated = [...ouiMappings];
                    updated[i] = { ...m, oui: e.target.value };
                    setOuiMappings(updated);
                  }}
                />
              </div>
              <div className="w-20 space-y-1">
                <Label className="text-xs">{t('AdvancedTab.oui.vlanLabel')}</Label>
                <IntegerInput aria-label={t('AdvancedTab.oui.vlanLabel')}
                  min={1}
                  max={4094}
                  value={m.vlan}
                  onValueChange={(n) => {
                    const updated = [...ouiMappings];
                    updated[i] = { ...m, vlan: n };
                    setOuiMappings(updated);
                  }}
                />
              </div>
              <div className="flex-1 space-y-1">
                <Label className="text-xs">{t('AdvancedTab.oui.descriptionLabel')}</Label>
                <Input aria-label={t('AdvancedTab.oui.descriptionLabel')}
                  placeholder={t('AdvancedTab.oui.descriptionPlaceholder')}
                  value={m.desc}
                  onChange={(e) => {
                    const updated = [...ouiMappings];
                    updated[i] = { ...m, desc: e.target.value };
                    setOuiMappings(updated);
                  }}
                />
              </div>
              <Button aria-label={t('common:remove')}
                variant="ghost"
                size="icon"
                onClick={() => setOuiMappings(ouiMappings.filter((_, j) => j !== i))}
                disabled={ouiMappings.length <= 1}
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </div>
          ))}
          <Button
            variant="outline"
            size="sm"
            onClick={() => setOuiMappings([...ouiMappings, { oui: '', vlan: 1, desc: '' }])}
          >
            <Plus className="mr-2 h-4 w-4" />
            {t('AdvancedTab.oui.addMapping')}
          </Button>
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={!mayWrite || ouiLoading || !ouiMappings.some(m => m.oui && isValidOuiPrefix(m.oui))}
              onClick={() => { void runOui(true); }}
            >
              {t('AdvancedTab.oui.preview')}
            </Button>
            <Button
              size="sm"
              disabled={!mayWrite || ouiLoading || !ouiMappings.some(m => m.oui && isValidOuiPrefix(m.oui))}
              onClick={() => { void runOui(false); }}
            >
              {ouiLoading ? t('AdvancedTab.common.applying') : t('AdvancedTab.common.apply')}
            </Button>
          </div>
          {ouiResult && (
            <pre className="bg-muted rounded p-3 text-xs font-mono overflow-x-auto max-h-[200px] overflow-y-auto whitespace-pre-wrap">
              {JSON.stringify(ouiResult, null, 2)}
            </pre>
          )}
        </CardContent>
      </Card>

      {/* CLI Profile */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm font-medium">{t('AdvancedTab.cli.title')}</CardTitle>
          <CardDescription>{t('AdvancedTab.cli.description')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-2">
            <Label className="text-xs">{t('AdvancedTab.cli.profileNameLabel')}</Label>
            <Input aria-label={t('AdvancedTab.cli.profileNameLabel')}
              placeholder={t('AdvancedTab.cli.profileNamePlaceholder')}
              value={cliProfileName}
              onChange={(e) => setCliProfileName(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label className="text-xs">{t('AdvancedTab.cli.portRangeLabel')}</Label>
            <Input verbatim aria-label={t('AdvancedTab.cli.portRangeLabel')}
              placeholder={t('AdvancedTab.cli.portRangePlaceholder')}
              value={cliPortRange}
              onChange={(e) => setCliPortRange(e.target.value)}
              aria-invalid={cliPorts.bad !== undefined}
              aria-describedby={cliPorts.bad !== undefined ? 'cli-ports-problem' : undefined}
            />
            {cliPorts.bad !== undefined && (
              <p id="cli-ports-problem" className="text-xs text-destructive">
                {t('AdvancedTab.cli.badPort', { value: cliPorts.bad })}
              </p>
            )}
          </div>
          <div className="space-y-2">
            <Label className="text-xs">{t('AdvancedTab.cli.configLabel')}</Label>
            <Textarea spellCheck={false} aria-label={t('AdvancedTab.cli.configLabel')}
              className="font-mono text-xs"
              rows={6}
              value={cliConfig}
              onChange={(e) => setCliConfig(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              {t('AdvancedTab.cli.keysHint', { keys: 'spanningTreeEnable, lldpMedEnable, portIsolationEnable, loopbackDetectEnable, flowControlEnable' })}
            </p>
          </div>
          <Button
            size="sm"
            className="w-full"
            disabled={!mayWrite || cliLoading || !cliProfileName.trim() || cliPorts.ports.length === 0}
            onClick={() => { void runCli(); }}
          >
            {cliLoading ? t('AdvancedTab.common.applying') : t('AdvancedTab.cli.applyProfile')}
          </Button>
          {cliResult && (
            <pre className="bg-muted rounded p-3 text-xs font-mono overflow-x-auto max-h-[200px] overflow-y-auto whitespace-pre-wrap">
              {JSON.stringify(cliResult, null, 2)}
            </pre>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

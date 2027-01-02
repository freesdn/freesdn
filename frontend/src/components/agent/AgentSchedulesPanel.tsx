// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * AgentSchedulesPanel, manage cron-based scan schedules for a site.
 *
 * Backend stores schedules in `agents.agent_schedules` and pushes
 * changes to connected agents via the `update_schedule` WS command.
 * The agent's SchedulerService hot-reloads, no daemon restart needed.
 */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LostAuthorBadge } from '@/components/auth/LostAuthorBadge';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Clock, Plus, Trash2, Pause, Play, RefreshCw, History, CheckCircle2, XCircle } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Label, RequiredMark } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { agentSchedulesApi, type AgentSchedule, type AgentScheduleRun } from '@/lib/api/agents';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { getApiErrorMessage } from '@/lib/api/errors';
import { UtcNote } from '@/components/ui/time-zone-note';
import { formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { FailedRead, ReadProblem } from '@/components/ui/empty-state';
import { splitList, splitMails } from '@/lib/listText';

interface Props {
  siteId?: string;
}

type TFunc = (key: string, opts?: Record<string, unknown>) => string;

const buildScanTypes = (t: TFunc) => [
  { value: 'quick', label: t('AgentSchedulesPanel.scanTypes.quick') },
  { value: 'camera', label: t('AgentSchedulesPanel.scanTypes.camera') },
  { value: 'voip', label: t('AgentSchedulesPanel.scanTypes.voip') },
  { value: 'iot', label: t('AgentSchedulesPanel.scanTypes.iot') },
  { value: 'port', label: t('AgentSchedulesPanel.scanTypes.port') },
  { value: 'windows', label: t('AgentSchedulesPanel.scanTypes.windows') },
  { value: 'full', label: t('AgentSchedulesPanel.scanTypes.full') },
];

// Common cron presets, operators rarely need finer than this.
const buildCronPresets = (t: TFunc) => [
  { value: '0 * * * *', label: t('AgentSchedulesPanel.cronPresets.hourly') },
  { value: '0 */4 * * *', label: t('AgentSchedulesPanel.cronPresets.every4h') },
  { value: '0 */6 * * *', label: t('AgentSchedulesPanel.cronPresets.every6h') },
  { value: '0 2 * * *', label: t('AgentSchedulesPanel.cronPresets.daily0200') },
  { value: '0 2 * * 0', label: t('AgentSchedulesPanel.cronPresets.weeklySun0200') },
];

interface FormState {
  name: string;
  scan_type: string;
  cron: string;
  targets: string;
  // Notification config (joined into the JSONB body server-side)
  email_to: string;
  slack_channel: string;
  notify_on_failure: boolean;
  notify_on_new_devices: number;
}

function _formatRelative(iso: string | null, t: TFunc): string {
  if (!iso) return t('AgentSchedulesPanel.relative.never');
  const ms = Date.now() - new Date(iso).getTime();
  if (ms < 0) return formatDateTime(new Date(iso));
  const s = Math.floor(ms / 1000);
  if (s < 60) return t('AgentSchedulesPanel.relative.secondsAgo', { n: s });
  const m = Math.floor(s / 60);
  if (m < 60) return t('AgentSchedulesPanel.relative.minutesAgo', { n: m });
  const h = Math.floor(m / 60);
  if (h < 24) return t('AgentSchedulesPanel.relative.hoursAgo', { n: h });
  const d = Math.floor(h / 24);
  if (d < 14) return t('AgentSchedulesPanel.relative.daysAgo', { n: d });
  return formatDateTime(new Date(iso), 'date');
}

function HistoryDialog({
  schedule,
  open,
  onOpenChange,
}: {
  schedule: AgentSchedule | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useTranslation('common');
  const runsQuery = useQuery({
    queryKey: ['schedule-runs', schedule?.id],
    queryFn: async () => {
      if (!schedule) return [];
      const resp = await agentSchedulesApi.listRuns(schedule.id, 50);
      return resp.data;
    },
    enabled: !!schedule && open,
    // A run may start or end while the dialog is open.
    staleTime: 0,
    refetchInterval: 15_000,
  });
  const { data: runs = [], isLoading } = runsQuery;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>
            {t('AgentSchedulesPanel.history.title', { name: schedule?.name || '' })}
          </DialogTitle>
        </DialogHeader>
        <div className="max-h-[400px] overflow-y-auto">
          {isLoading ? (
            <div className="text-sm text-muted-foreground p-4">{t('AgentSchedulesPanel.loading')}</div>
          ) : runsQuery.isError && !runsQuery.data ? (
            <FailedRead read={runsQuery} />
          ) : runs.length === 0 ? (
            <div className="text-sm text-muted-foreground p-4">
              {t('AgentSchedulesPanel.history.empty')}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('AgentSchedulesPanel.history.columns.status')}</TableHead>
                  <TableHead>{t('AgentSchedulesPanel.history.columns.started')}</TableHead>
                  <TableHead>{t('AgentSchedulesPanel.history.columns.duration')}</TableHead>
                  <TableHead>{t('AgentSchedulesPanel.history.columns.devices')}</TableHead>
                  <TableHead>{t('AgentSchedulesPanel.history.columns.error')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((r: AgentScheduleRun) => (
                  <TableRow key={r.id}>
                    <TableCell>
                      {r.status === 'completed' ? (
                        <span className="inline-flex items-center gap-1 text-success">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {t('AgentSchedulesPanel.runStatus.completed')}
                        </span>
                      ) : r.status === 'failed' ? (
                        <span className="inline-flex items-center gap-1 text-destructive">
                          <XCircle className="h-3.5 w-3.5" />
                          {t('AgentSchedulesPanel.runStatus.failed')}
                        </span>
                      ) : (
                        <Badge variant="outline">{statusText(t, r.status)}</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-xs">
                      {formatDateTime(new Date(r.started_at))}
                    </TableCell>
                    <TableCell className="text-xs">
                      {r.duration_seconds != null
                        ? formatUnit(r.duration_seconds, 'second', 1)
                        : '-'}
                    </TableCell>
                    <TableCell className="text-xs">{r.device_count}</TableCell>
                    <TableCell title={r.error_message || undefined} className="min-w-40 max-w-72 text-xs text-destructive whitespace-normal [overflow-wrap:anywhere]">
                      {r.error_message || ''}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

const EMPTY_FORM: FormState = {
  name: '',
  scan_type: 'quick',
  cron: '0 */4 * * *',
  targets: '',
  email_to: '',
  slack_channel: '',
  notify_on_failure: false,
  notify_on_new_devices: 0,
};

export function AgentSchedulesPanel({ siteId }: Props) {
  const { t } = useTranslation(['common', 'agents']);
  const { toast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const scanTypes = buildScanTypes(t);
  const cronPresets = buildCronPresets(t);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [historyFor, setHistoryFor] = useState<AgentSchedule | null>(null);

  const read = useQuery({
    queryKey: ['agent-schedules', siteId],
    queryFn: async () => {
      const resp = await agentSchedulesApi.list({ site_id: siteId });
      return resp.data;
    },
    enabled: !!siteId,
  });
  const { data: schedules = [], isLoading, refetch } = read;

  const mayWrite = useMayWrite('discovery:write');
  const createMutation = useMutation({
    mutationFn: async (data: FormState) => {
      if (!siteId) throw new Error(t('AgentSchedulesPanel.errors.siteRequired'));
      const channels: Record<string, unknown> = {};
      const emails = splitMails(data.email_to);
      if (emails.length > 0) channels.email = { to: emails };
      if (data.slack_channel.trim()) {
        channels.slack = { channel: data.slack_channel.trim() };
      }
      return agentSchedulesApi.create(siteId, {
        name: data.name,
        scan_type: data.scan_type,
        cron: data.cron,
        targets: splitList(data.targets),
        enabled: true,
        notification_channels: channels,
        notify_on_failure: data.notify_on_failure,
        notify_on_new_devices: Math.max(0, data.notify_on_new_devices || 0),
      });
    },
    onSuccess: () => {
      toast({ title: t('AgentSchedulesPanel.toasts.created') });
      setDialogOpen(false);
      setForm(EMPTY_FORM);
      queryClient.invalidateQueries({ queryKey: ['agent-schedules'] });
    },
    onError: (err: any) => {
      toast({
        title: t('AgentSchedulesPanel.toasts.createFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: async (s: AgentSchedule) =>
      agentSchedulesApi.update(s.id, {
        name: s.name,
        scan_type: s.scan_type,
        cron: s.cron,
        targets: s.targets,
        interface: s.interface,
        enabled: !s.enabled,
        agent_id: s.agent_id,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-schedules'] });
    },
    onError: (err: unknown, s) => {
      toast({
        title: s.enabled
          ? t('AgentSchedulesPanel.toasts.disableFailed', { name: s.name })
          : t('AgentSchedulesPanel.toasts.enableFailed', { name: s.name }),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => agentSchedulesApi.remove(id),
    onSuccess: () => {
      toast({ title: t('AgentSchedulesPanel.toasts.deleted') });
      queryClient.invalidateQueries({ queryKey: ['agent-schedules'] });
    },
    onError: (err: unknown) => {
      toast({
        title: t('AgentSchedulesPanel.toasts.deleteFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  if (!siteId) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-muted-foreground">
          {t('AgentSchedulesPanel.selectSite')}
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <Clock className="h-5 w-5 text-primary" />
            {t('AgentSchedulesPanel.title')}
            <Badge variant="secondary">{read.data ? schedules.length : '-'}</Badge>
          </CardTitle>
          <div className="flex items-center gap-2">
            <Button aria-label={t('agents:rowAction', { action: t('common:refresh'), name: t('AgentSchedulesPanel.title') })} title={t('common:refresh')} variant="outline" size="sm" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4" />
            </Button>
            <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
              <DialogTrigger asChild>
                <Button size="sm" disabled={!mayWrite}>
                  <Plus className="h-4 w-4 mr-1" />
                  {t('AgentSchedulesPanel.actions.newSchedule')}
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>{t('AgentSchedulesPanel.dialog.title')}</DialogTitle>
                </DialogHeader>
                <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createMutation.mutate(form); }}>
                <div className="space-y-3 pt-2">
                  <div>
                    <Label>{t('AgentSchedulesPanel.fields.name')}<RequiredMark /></Label>
                    <Input required aria-label={t('AgentSchedulesPanel.fields.name')}
                      placeholder={t('AgentSchedulesPanel.fields.namePlaceholder')}
                      value={form.name}
                      onChange={(e) => setForm({ ...form, name: e.target.value })}
                    />
                  </div>
                  <div>
                    <Label>{t('AgentSchedulesPanel.fields.scanType')}</Label>
                    <Select
                      value={form.scan_type}
                      onValueChange={(v) => setForm({ ...form, scan_type: v })}
                    >
                      <SelectTrigger aria-label={t('AgentSchedulesPanel.fields.scanType')}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {scanTypes.map((s) => (
                          <SelectItem key={s.value} value={s.value}>
                            {s.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <Label>{t('AgentSchedulesPanel.fields.cron')}</Label>
                    <Select
                      value={form.cron}
                      onValueChange={(v) => setForm({ ...form, cron: v })}
                    >
                      <SelectTrigger aria-label={t('AgentSchedulesPanel.fields.cron')}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {cronPresets.map((p) => (
                          <SelectItem key={p.value} value={p.value}>
                            {p.label} ({p.value})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Input aria-label={t('common:cronExpression')}
                      className="mt-2"
                      placeholder={t('AgentSchedulesPanel.fields.cronPlaceholder')}
                      value={form.cron}
                      onChange={(e) => setForm({ ...form, cron: e.target.value })}
                    />
                    <UtcNote hour={2} className="mt-1" />
                  </div>
                  <div>
                    <Label>{t('AgentSchedulesPanel.fields.targets')}</Label>
                    <CheckedInput check="addressList" aria-label={t('AgentSchedulesPanel.fields.targets')}
                      placeholder="192.168.1.0/24"
                      value={form.targets}
                      onChange={(e) => setForm({ ...form, targets: e.target.value })}
                    />
                  </div>

                  {/* Notifications block, optional, all fields blank by default */}
                  <div className="border-t pt-3 space-y-3">
                    <div className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">
                      {t('AgentSchedulesPanel.notifications.heading')}
                    </div>
                    <div>
                      <Label>{t('AgentSchedulesPanel.notifications.emailRecipients')}</Label>
                      <Input inputMode="email" aria-label={t('AgentSchedulesPanel.notifications.emailRecipients')}
                        placeholder="ops@example.com, alerts@example.com"
                        value={form.email_to}
                        onChange={(e) => setForm({ ...form, email_to: e.target.value })}
                      />
                    </div>
                    <div>
                      <Label>{t('AgentSchedulesPanel.notifications.slackChannel')}</Label>
                      <Input aria-label={t('AgentSchedulesPanel.notifications.slackChannel')}
                        placeholder="#alerts"
                        value={form.slack_channel}
                        onChange={(e) =>
                          setForm({ ...form, slack_channel: e.target.value })
                        }
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <label className="flex items-center gap-2 text-sm">
                        <input
                          type="checkbox"
                          checked={form.notify_on_failure}
                          onChange={(e) =>
                            setForm({ ...form, notify_on_failure: e.target.checked })
                          }
                        />
                        {t('AgentSchedulesPanel.notifications.notifyOnFailure')}
                      </label>
                      <div>
                        <Label className="text-xs">{t('AgentSchedulesPanel.notifications.alertNewHosts')}</Label>
                        <IntegerInput aria-label={t('AgentSchedulesPanel.notifications.alertNewHosts')}
                          min={0}
                          max={10000}
                          value={form.notify_on_new_devices}
                          onValueChange={(n) =>
                            setForm({
                              ...form,
                              notify_on_new_devices: n,
                            })
                          }
                        />
                      </div>
                    </div>
                  </div>
                </div>
                <DialogFooter>
                  <Button type="button"
                    variant="outline"
                    onClick={() => setDialogOpen(false)}
                  >
                    {t('AgentSchedulesPanel.actions.cancel')}
                  </Button>
                  <Button
                    type="submit"
                    disabled={!form.name.trim() || netProblem('addressList', splitList(form.targets).join(',')) || createMutation.isPending}
                  >
                    {t('AgentSchedulesPanel.actions.create')}
                  </Button>
                </DialogFooter>
                </form>
              </DialogContent>
            </Dialog>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {!mayWrite && <p className="mb-3 text-sm text-muted-foreground">{t('agents:AgentSchedulesPanel.viewOnly')}</p>}
        <ReadProblem read={read} message={t('AgentSchedulesPanel.loadError')} className="mb-3" />
        {read.isError && !read.data ? null : isLoading ? (
          <div className="text-sm text-muted-foreground p-4">{t('AgentSchedulesPanel.loading')}</div>
        ) : schedules.length === 0 ? (
          <div className="text-sm text-muted-foreground p-4">
            {t('AgentSchedulesPanel.empty')}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('AgentSchedulesPanel.columns.name')}</TableHead>
                <TableHead>{t('AgentSchedulesPanel.columns.cron')}</TableHead>
                <TableHead>{t('AgentSchedulesPanel.columns.type')}</TableHead>
                <TableHead>{t('AgentSchedulesPanel.columns.targets')}</TableHead>
                <TableHead>{t('AgentSchedulesPanel.columns.lastFired')}</TableHead>
                <TableHead aria-label={t('common:actions')} />
              </TableRow>
            </TableHeader>
            <TableBody>
              {schedules.map((s) => (
                <TableRow key={s.id}>
                  <TableCell className="font-medium">
                    {s.name} <LostAuthorBadge show={s.author_lost_access} />
                    {!s.enabled ? (
                      <Badge variant="outline" className="ml-2 text-xs">
                        {t('AgentSchedulesPanel.disabled')}
                      </Badge>
                    ) : null}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{s.cron}</TableCell>
                  <TableCell>{scanTypes.find((type) => type.value === s.scan_type)?.label ?? s.scan_type}</TableCell>
                  <TableCell className="text-xs">
                    {(s.targets || []).join(', ') || '-'}
                  </TableCell>
                  <TableCell
                    className="text-xs text-muted-foreground"
                    title={
                      s.last_fired_at
                        ? formatDateTime(new Date(s.last_fired_at))
                        : t('AgentSchedulesPanel.neverFired')
                    }
                  >
                    {_formatRelative(s.last_fired_at, t)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={() => setHistoryFor(s)}
                      aria-label={t('agents:rowAction', { action: t('AgentSchedulesPanel.actions.viewHistory'), name: s.name })} title={t('AgentSchedulesPanel.actions.viewHistory')}
                    >
                      <History className="h-4 w-4" />
                    </Button>
                    <Button disabled={!mayWrite || toggleMutation.isPending}
                      variant="ghost"
                      size="icon"
                      onClick={() => toggleMutation.mutate(s)}
                      aria-label={t('agents:rowAction', { action: s.enabled ? t('AgentSchedulesPanel.actions.disable') : t('AgentSchedulesPanel.actions.enable'), name: s.name })}
                      title={s.enabled ? t('AgentSchedulesPanel.actions.disable') : t('AgentSchedulesPanel.actions.enable')}
                    >
                      {s.enabled ? (
                        <Pause className="h-4 w-4" />
                      ) : (
                        <Play className="h-4 w-4" />
                      )}
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={!mayWrite}
                      title={t('AgentSchedulesPanel.actions.delete')}
                      aria-label={t('deleteNamed', { name: s.name })}
                      onClick={async () => {
                        const ok = await confirm({
                          title: t('AgentSchedulesPanel.confirmDelete', { name: s.name }),
                          description: t('AgentSchedulesPanel.confirmDeleteDescription'),
                          items: [s.name],
                          confirmLabel: t('AgentSchedulesPanel.actions.delete'),
                          destructive: true,
                        });
                        if (ok) deleteMutation.mutate(s.id);
                      }}
                    >
                      <Trash2 className="h-4 w-4 text-destructive" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
      <HistoryDialog
        schedule={historyFor}
        open={!!historyFor}
        onOpenChange={(o) => !o && setHistoryFor(null)}
      />
    </Card>
  );
}

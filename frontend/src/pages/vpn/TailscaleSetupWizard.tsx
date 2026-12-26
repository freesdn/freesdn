/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useEffect } from 'react';
import { controlServerProblem, controlServerValue } from './controlServer';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Loader2,
  Copy,
  ExternalLink,
  Globe,
  Key,
  Settings,
  Wifi,
  WifiOff,
  RefreshCw,
  LogOut,
  Power,
  Eye,
  EyeOff,
  ChevronRight,
  Zap,
  Lock,
  Info,
} from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { StaleReadBanner } from '@/components/ui/empty-state';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import {
  vpnApi,
  type TailscaleSetupStatus,
  type TailscaleSetupState,
  type TailscaleAuthKeyLogin,
  type TailscaleConfigureRequest,
} from '@/lib/api';
import { getApiErrorMessage, parseApiError } from '@/lib/api/errors';
import { NewTabHint } from '@/components/ui/new-tab-hint';

// ─── State Visual Mapping ────────────────────────────────────────────────────

type StateConfigEntry = {
  label: string;
  color: string;
  icon: React.ComponentType<{ className?: string }>;
  description: string;
};

const buildStateConfig = (
  t: (key: string) => string,
): Record<TailscaleSetupState, StateConfigEntry> => ({
  not_installed: {
    label: t('TailscaleSetupWizard.states.not_installed.label'),
    color: 'text-muted-foreground bg-muted border-border',
    icon: XCircle,
    description: t('TailscaleSetupWizard.states.not_installed.description'),
  },
  daemon_stopped: {
    label: t('TailscaleSetupWizard.states.daemon_stopped.label'),
    color: 'text-warning bg-warning/10 border-warning/20',
    icon: AlertTriangle,
    description: t('TailscaleSetupWizard.states.daemon_stopped.description'),
  },
  needs_login: {
    label: t('TailscaleSetupWizard.states.needs_login.label'),
    color: 'text-warning bg-warning/10 border-warning/20',
    icon: Key,
    description: t('TailscaleSetupWizard.states.needs_login.description'),
  },
  disconnected: {
    label: t('TailscaleSetupWizard.states.disconnected.label'),
    color: 'text-warning bg-warning/10 border-warning/20',
    icon: Power,
    description: t('TailscaleSetupWizard.states.disconnected.description'),
  },
  awaiting_auth: {
    label: t('TailscaleSetupWizard.states.awaiting_auth.label'),
    color: 'text-info bg-info/10 border-info/20',
    icon: Loader2,
    description: t('TailscaleSetupWizard.states.awaiting_auth.description'),
  },
  needs_approval: {
    label: t('TailscaleSetupWizard.states.needs_approval.label'),
    color: 'text-warning bg-warning/10 border-warning/20',
    icon: Key,
    description: t('TailscaleSetupWizard.states.needs_approval.description'),
  },
  starting: {
    label: t('TailscaleSetupWizard.states.starting.label'),
    color: 'text-info bg-info/10 border-info/20',
    icon: Loader2,
    description: t('TailscaleSetupWizard.states.starting.description'),
  },
  connected: {
    label: t('TailscaleSetupWizard.states.connected.label'),
    color: 'text-success bg-success/10 border-success/20',
    icon: CheckCircle,
    description: t('TailscaleSetupWizard.states.connected.description'),
  },
  error: {
    label: t('TailscaleSetupWizard.states.error.label'),
    color: 'text-destructive bg-destructive/10 border-destructive/20',
    icon: XCircle,
    description: t('TailscaleSetupWizard.states.error.description'),
  },
});

/** What the server adds to its fixed reply: which settings the login kept, and which it could not keep. */
const loginRemark = (message: string | undefined, fixed: string) =>
  message?.startsWith(fixed) ? message.slice(fixed.length).trim() : '';

// ─── Setup Status Banner ─────────────────────────────────────────────────────

function SetupStatusBanner({ status }: { status: TailscaleSetupStatus }) {
  const { t } = useTranslation('vpn');
  const stateConfig = buildStateConfig(t);
  const config = stateConfig[status.state] || stateConfig.error;
  const Icon = config.icon;

  return (
    <div className={`rounded-lg border p-4 ${config.color}`}>
      <div className="flex items-start gap-3">
        <Icon className={`h-5 w-5 mt-0.5 ${status.state === 'awaiting_auth' ? 'animate-spin' : ''}`} />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 mb-1">
            <span className="font-semibold">{config.label}</span>
            {status.version && (
              <Badge variant="outline" className="text-xs font-mono">
                v{status.version}
              </Badge>
            )}
          </div>
          <p className="text-sm">{config.description}</p>
          {status.message && status.state === 'error' && (
            <p className="text-sm mt-1 font-mono">{status.message}</p>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Connected Info Panel ────────────────────────────────────────────────────

function ConnectedInfoPanel({ status }: { status: TailscaleSetupStatus }) {
  const { toast } = useToast();
  const { t } = useTranslation('vpn');
  const { copy } = useCopyToClipboard();

  const copyToClipboard = async (text: string, label: string) => {
    if (await copy(text)) {
      toast({ title: t('TailscaleSetupWizard.toast.copied.title'), description: t('TailscaleSetupWizard.toast.copied.description', { label }) });
    } else {
      toast({ title: t('TailscaleSetupWizard.toast.copyFailed.title'), description: t('CopyButton.failedHint', { ns: 'common' }), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <Globe className="h-4 w-4 text-primary" />
          {t('TailscaleSetupWizard.nodeInfo.title')}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Hostname */}
          <div className="space-y-1">
            <span className="text-xs text-muted-foreground uppercase tracking-wide">{t('TailscaleSetupWizard.nodeInfo.hostname')}</span>
            <div className="flex items-center gap-2">
              <span className="font-mono text-sm font-medium">{status.hostname || t('TailscaleSetupWizard.nodeInfo.notAvailable')}</span>
              {status.hostname && (
                <Button variant="ghost" size="icon" className="h-6 w-6" aria-label={t('TailscaleSetupWizard.actions.copyField', { label: t('TailscaleSetupWizard.nodeInfo.hostname') })} onClick={() => void copyToClipboard(status.hostname!, t('TailscaleSetupWizard.nodeInfo.hostname'))}>
                  <Copy className="h-3 w-3" />
                </Button>
              )}
            </div>
          </div>

          {/* Tailscale IP */}
          <div className="space-y-1">
            <span className="text-xs text-muted-foreground uppercase tracking-wide">{t('TailscaleSetupWizard.nodeInfo.tailscaleIp')}</span>
            <div className="flex items-center gap-2">
              <span className="font-mono text-sm font-medium">{status.tailscale_ip || t('TailscaleSetupWizard.nodeInfo.notAvailable')}</span>
              {status.tailscale_ip && (
                <Button variant="ghost" size="icon" className="h-6 w-6" aria-label={t('TailscaleSetupWizard.actions.copyField', { label: t('TailscaleSetupWizard.nodeInfo.tailscaleIp') })} onClick={() => void copyToClipboard(status.tailscale_ip!, t('TailscaleSetupWizard.nodeInfo.tailscaleIp'))}>
                  <Copy className="h-3 w-3" />
                </Button>
              )}
            </div>
          </div>

          {/* Tailnet */}
          <div className="space-y-1">
            <span className="text-xs text-muted-foreground uppercase tracking-wide">{t('TailscaleSetupWizard.nodeInfo.tailnet')}</span>
            <span className="font-mono text-sm block">{status.tailnet || t('TailscaleSetupWizard.nodeInfo.notAvailable')}</span>
          </div>

          {/* MagicDNS */}
          <div className="space-y-1">
            <span className="text-xs text-muted-foreground uppercase tracking-wide">{t('TailscaleSetupWizard.nodeInfo.magicDns')}</span>
            <div className="flex items-center gap-2">
              {status.magic_dns_enabled ? (
                <Badge variant="outline" className="text-xs text-success border-success/30">{t('TailscaleSetupWizard.nodeInfo.enabled')}</Badge>
              ) : (
                <Badge variant="outline" className="text-xs">{t('TailscaleSetupWizard.nodeInfo.disabled')}</Badge>
              )}
              {status.magic_dns_suffix && (
                <span className="text-xs text-muted-foreground font-mono">{status.magic_dns_suffix}</span>
              )}
            </div>
          </div>

          {/* Peer Count */}
          <div className="space-y-1">
            <span className="block text-xs text-muted-foreground uppercase tracking-wide">{t('TailscaleSetupWizard.nodeInfo.peers')}</span>
            <span className="block text-sm font-medium">{t('TailscaleSetupWizard.nodeInfo.peerCount', { count: status.peer_count ?? 0 })}</span>
          </div>

          {/* Additional IPs */}
          {status.tailscale_ips && status.tailscale_ips.length > 1 && (
            <div className="space-y-1">
              <span className="text-xs text-muted-foreground uppercase tracking-wide">{t('TailscaleSetupWizard.nodeInfo.ipv6')}</span>
              <span title={status.tailscale_ips[1]} className="font-mono text-xs block truncate">{status.tailscale_ips[1]}</span>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// ─── Auth Key Login Form ─────────────────────────────────────────────────────

function AuthKeyLoginForm({
  onLogin,
  isLoading,
  offKeeps,
}: {
  onLogin: (data: TailscaleAuthKeyLogin) => void;
  isLoading: boolean;
  /** The server keeps what the node has where a switch is off (since it reports `advertise_exit_node`). */
  offKeeps: boolean;
}) {
  const { t } = useTranslation('vpn');
  // The server's own rule for every change here (vpn.py).
  const mayWrite = useMayWrite('vpn:write');
  const [authKey, setAuthKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [hostname, setHostname] = useState('freesdn-controller');
  const [acceptRoutes, setAcceptRoutes] = useState(true);
  const [advertiseRoutes, setAdvertiseRoutes] = useState('');
  const [advertiseExitNode, setAdvertiseExitNode] = useState(false);
  const [shieldsUp, setShieldsUp] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [loginServer, setLoginServer] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!authKey.trim() || controlServerProblem(loginServer)) return;
    onLogin({
      auth_key: authKey.trim(),
      hostname: hostname.trim() || undefined,
      accept_routes: acceptRoutes,
      advertise_routes: advertiseRoutes ? advertiseRoutes.split(',').map(r => r.trim()).filter(Boolean) : undefined,
      advertise_exit_node: advertiseExitNode,
      shields_up: shieldsUp,
      login_server: controlServerValue(loginServer),
    });
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {/* Auth Key */}
      <div className="space-y-2">
        <Label htmlFor="authKey" className="flex items-center gap-1.5">
          <Key className="h-3.5 w-3.5" />
          {t('TailscaleSetupWizard.authKeyForm.authKeyLabel')}
        </Label>
        <div className="relative">
          <Input
            id="authKey"
            type={showKey ? 'text' : 'password'}
            placeholder="tskey-auth-..."
            value={authKey}
            onChange={(e) => setAuthKey(e.target.value)}
            maxLength={512}
            className="pr-10 font-mono text-sm"
            autoComplete="new-password"
          />
          <Button aria-label={showKey ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showKey}
            type="button"
            variant="ghost"
            size="icon"
            className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7"
            onClick={() => setShowKey(!showKey)}
          >
            {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">
          {t('TailscaleSetupWizard.authKeyForm.authKeyHelpPrefix')}{' '}
          <a href="https://login.tailscale.com/admin/settings/keys" target="_blank" rel="noopener noreferrer" className="underline hover:text-foreground">
            {t('TailscaleSetupWizard.adminConsole')}
            <ExternalLink className="ml-0.5 inline h-3 w-3 align-baseline" aria-hidden="true" />
            <NewTabHint />
          </a>
          {t('TailscaleSetupWizard.authKeyForm.authKeyHelpSuffix')}
        </p>
      </div>

      {/* Hostname */}
      <div className="space-y-2">
        <Label htmlFor="hostname">{t('TailscaleSetupWizard.fields.hostname')}</Label>
        <Input verbatim
          id="hostname"
          placeholder="freesdn-controller"
          value={hostname}
          onChange={(e) => setHostname(e.target.value)}
          className="font-mono text-sm"
        />
        <p className="text-xs text-muted-foreground">
          {t('TailscaleSetupWizard.fields.hostnameHelp')}
        </p>
      </div>

      {/* Advanced Options Toggle */}
      <Button
        aria-expanded={showAdvanced}
        type="button"
        variant="ghost"
        size="sm"
        className="text-xs text-muted-foreground"
        onClick={() => setShowAdvanced(!showAdvanced)}
      >
        <Settings className="mr-1 h-3 w-3" />
        {showAdvanced ? t('TailscaleSetupWizard.advanced.hide') : t('TailscaleSetupWizard.advanced.show')}{' '}
        {t('TailscaleSetupWizard.advanced.label')}
        <ChevronRight className={`ml-1 h-3 w-3 transition-transform ${showAdvanced ? 'rotate-90' : ''}`} />
      </Button>

      <AnimatePresence>
        {showAdvanced && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            className="space-y-4 overflow-hidden"
          >
            <ControlServerField id="authkey-login-server" value={loginServer} onChange={setLoginServer} />

            {/* Accept Routes */}
            <div className="flex items-center justify-between rounded-lg border p-3">
              <div className="space-y-0.5">
                <Label className="text-sm">{t('TailscaleSetupWizard.options.acceptRoutes.label')}</Label>
                <p className="text-xs text-muted-foreground">{t('TailscaleSetupWizard.options.acceptRoutes.descriptionLogin')}</p>
              </div>
              <Switch aria-label={t('TailscaleSetupWizard.options.acceptRoutes.label')} checked={acceptRoutes} onCheckedChange={setAcceptRoutes} />
            </div>

            {/* Advertise Routes */}
            <div className="space-y-2">
              <Label>{t('TailscaleSetupWizard.options.advertiseRoutes.label')}</Label>
              <Input verbatim aria-label={t('TailscaleSetupWizard.options.advertiseRoutes.label')}
                placeholder="10.0.0.0/24, 192.168.1.0/24"
                value={advertiseRoutes}
                onChange={(e) => setAdvertiseRoutes(e.target.value)}
                className="font-mono text-sm"
              />
              <p className="text-xs text-muted-foreground">
                {t('TailscaleSetupWizard.options.advertiseRoutes.description')}
              </p>
            </div>

            {/* Exit Node */}
            <div className="flex items-center justify-between rounded-lg border p-3">
              <div className="space-y-0.5">
                <Label className="text-sm">{t('TailscaleSetupWizard.options.exitNode.label')}</Label>
                <p className="text-xs text-muted-foreground">{t('TailscaleSetupWizard.options.exitNode.description')}</p>
              </div>
              <Switch aria-label={t('TailscaleSetupWizard.options.exitNode.label')} checked={advertiseExitNode} onCheckedChange={setAdvertiseExitNode} />
            </div>

            {/* Shields Up */}
            <div className="flex items-center justify-between rounded-lg border p-3">
              <div className="space-y-0.5">
                <Label className="text-sm">{t('TailscaleSetupWizard.options.shieldsUp.label')}</Label>
                <p className="text-xs text-muted-foreground">{t('TailscaleSetupWizard.options.shieldsUp.descriptionLogin')}</p>
              </div>
              <Switch aria-label={t('TailscaleSetupWizard.options.shieldsUp.label')} checked={shieldsUp} onCheckedChange={setShieldsUp} />
            </div>
            {offKeeps && <p className="text-xs text-muted-foreground">{t('TailscaleSetupWizard.authKeyForm.offKeepsNote')}</p>}
          </motion.div>
        )}
      </AnimatePresence>

      {/* Submit */}
      <Button type="submit" className="w-full" disabled={!mayWrite || !authKey.trim() || isLoading || controlServerProblem(loginServer)}>
        {isLoading ? (
          <>
            <Loader2 className="mr-2 h-4 w-4 animate-spin" />
            {t('TailscaleSetupWizard.authKeyForm.authenticating')}
          </>
        ) : (
          <>
            <Lock className="mr-2 h-4 w-4" />
            {t('TailscaleSetupWizard.authKeyForm.connect')}
          </>
        )}
      </Button>
    </form>
  );
}

// ─── Interactive Login Panel ─────────────────────────────────────────────────

function InteractiveLoginPanel({
  loginUrl,
  remark,
  onStartLogin,
  isLoading,
}: {
  loginUrl?: string;
  /** What the server said about the node's settings when it gave the link. */
  remark?: string;
  onStartLogin: (login: { hostname?: string; login_server?: string }) => void;
  isLoading: boolean;
}) {
  const { toast } = useToast();
  const { t } = useTranslation('vpn');
  // The server's own rule for every change here (vpn.py).
  const mayWrite = useMayWrite('vpn:write');
  const [hostname, setHostname] = useState('freesdn-controller');
  const [loginServer, setLoginServer] = useState('');

  const { copy } = useCopyToClipboard();

  const copyUrl = async () => {
    if (!loginUrl) return;
    if (await copy(loginUrl)) {
      toast({ title: t('TailscaleSetupWizard.toast.copied.title'), description: t('TailscaleSetupWizard.toast.loginUrlCopied') });
    } else {
      toast({ title: t('TailscaleSetupWizard.toast.copyFailed.title'), description: t('CopyButton.failedHint', { ns: 'common' }), variant: 'destructive' });
    }
  };

  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <Label>{t('TailscaleSetupWizard.fields.hostname')}</Label>
        <Input verbatim aria-label={t('TailscaleSetupWizard.fields.hostname')}
          placeholder="freesdn-controller"
          value={hostname}
          onChange={(e) => setHostname(e.target.value)}
          className="font-mono text-sm"
        />
      </div>

      {!loginUrl && <ControlServerField id="browser-login-server" value={loginServer} onChange={setLoginServer} />}

      {!loginUrl ? (
        <Button
          onClick={() => onStartLogin({ hostname: hostname.trim() || undefined, login_server: controlServerValue(loginServer) })}
          className="w-full"
          disabled={!mayWrite || isLoading || controlServerProblem(loginServer)}
        >
          {isLoading ? (
            <>
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              {t('TailscaleSetupWizard.interactive.generating')}
            </>
          ) : (
            <>
              <Globe className="mr-2 h-4 w-4" />
              {t('TailscaleSetupWizard.interactive.loginViaBrowser')}
            </>
          )}
        </Button>
      ) : (
        <div className="space-y-3">
          <Alert>
            <Info className="h-4 w-4" />
            <AlertDescription>
              {t('TailscaleSetupWizard.interactive.openUrlInstruction')}
              {remark && <p className="mt-1 break-words">{remark}</p>}
            </AlertDescription>
          </Alert>

          <div className="flex items-center gap-2 rounded-lg border bg-muted/50 p-3">
            <code className="flex-1 text-xs font-mono break-all select-all">{loginUrl}</code>
            <Button variant="outline" size="sm" onClick={() => void copyUrl()}>
              <Copy className="h-3 w-3 mr-1" />
              {t('TailscaleSetupWizard.actions.copy')}
            </Button>
          </div>

          <div className="flex gap-2">
            <Button asChild variant="default" className="w-full"><a href={loginUrl} target="_blank" rel="noopener noreferrer" className="flex-1">
                <ExternalLink className="mr-2 h-4 w-4" />
                {t('TailscaleSetupWizard.interactive.openInBrowser')}
                <NewTabHint />
              </a></Button>
          </div>

          <p className="text-xs text-muted-foreground text-center">
            {t('TailscaleSetupWizard.interactive.autoUpdateNote')}
          </p>
        </div>
      )}
    </div>
  );
}

// ─── Control server (optional, for Headscale) ────────────────────────────────

function ControlServerField({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  const { t } = useTranslation('vpn');
  const invalid = controlServerProblem(value);
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{t('TailscaleSetupWizard.fields.controlServer')}</Label>
      <Input verbatim
        id={id}
        type="url"
        placeholder="https://headscale.example.com"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid}
        aria-describedby={`${id}-help`}
        className="font-mono text-sm"
      />
      <p id={`${id}-help`} className={invalid ? 'text-xs text-destructive' : 'text-xs text-muted-foreground'}>
        {invalid ? t('TailscaleSetupWizard.fields.controlServerInvalid') : t('TailscaleSetupWizard.fields.controlServerHelp')}
      </p>
    </div>
  );
}

// ─── Configure Panel (for connected state) ───────────────────────────────────

type SettingChoice = 'keep' | 'on' | 'off';

/** One on/off setting: it stays as it is unless one is chosen. The server reports the current value of few of them. */
function SettingChoiceRow({
  label,
  description,
  note,
  value,
  onChange,
  canTurnOff = true,
}: {
  label: string;
  description: string;
  note?: string;
  value: SettingChoice;
  onChange: (value: SettingChoice) => void;
  canTurnOff?: boolean;
}) {
  const { t } = useTranslation('vpn');
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3">
      <div className="min-w-0 flex-1 basis-48 space-y-0.5">
        <Label className="text-sm">{label}</Label>
        <p className="text-xs text-muted-foreground">{description}</p>
        {note && <p className="break-words text-xs text-muted-foreground">{note}</p>}
      </div>
      <Select value={value} onValueChange={(v) => onChange(v as SettingChoice)}>
        <SelectTrigger aria-label={label} className="w-40"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="keep">{t('TailscaleSetupWizard.configure.noChange')}</SelectItem>
          <SelectItem value="on">{t('TailscaleSetupWizard.configure.turnOn')}</SelectItem>
          {canTurnOff && <SelectItem value="off">{t('TailscaleSetupWizard.configure.turnOff')}</SelectItem>}
        </SelectContent>
      </Select>
    </div>
  );
}

function ConfigurePanel({
  status,
  onConfigure,
  isLoading,
}: {
  status: TailscaleSetupStatus;
  onConfigure: (data: TailscaleConfigureRequest) => void;
  isLoading: boolean;
}) {
  const { t } = useTranslation('vpn');
  // The server's own rule for every change here (vpn.py).
  const mayWrite = useMayWrite('vpn:write');
  const confirmAction = useConfirm();
  // A server that does not report the exit node drops advertise_exit_node=false, so it offers no "Turn off".
  const exitNode = status.advertise_exit_node;
  // The status reply has the hostname, on newer servers the exit node, and none of the other settings. The form used
  // to show fixed defaults for them and send them all, so renaming the node also turned Shields Up off. Only a setting
  // chosen here is sent.
  const [hostname, setHostname] = useState(status.hostname || '');
  const [acceptRoutes, setAcceptRoutes] = useState<SettingChoice>('keep');
  const [routesChoice, setRoutesChoice] = useState<'keep' | 'set' | 'none'>('keep');
  const [advertiseRoutes, setAdvertiseRoutes] = useState('');
  const [acceptDns, setAcceptDns] = useState<SettingChoice>('keep');
  const [advertiseExitNode, setAdvertiseExitNode] = useState<SettingChoice>('keep');
  const [shieldsUp, setShieldsUp] = useState<SettingChoice>('keep');

  const routes = advertiseRoutes.split(',').map((r) => r.trim()).filter(Boolean);
  const changes: TailscaleConfigureRequest = {};
  if (hostname.trim() && hostname.trim() !== (status.hostname || '')) changes.hostname = hostname.trim();
  if (acceptRoutes !== 'keep') changes.accept_routes = acceptRoutes === 'on';
  if (routesChoice === 'none') changes.advertise_routes = [];
  if (routesChoice === 'set' && routes.length > 0) changes.advertise_routes = routes;
  if (acceptDns !== 'keep') changes.accept_dns = acceptDns === 'on';
  if (advertiseExitNode !== 'keep') changes.advertise_exit_node = advertiseExitNode === 'on';
  if (advertiseExitNode === 'off') changes.confirm_exit_node_off = true;
  if (shieldsUp !== 'keep') changes.shields_up = shieldsUp === 'on';
  const nothingToSend = Object.keys(changes).length === 0;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (nothingToSend) return;
    // Asked first, because other devices may send their internet traffic through this node.
    if (changes.confirm_exit_node_off) {
      const ok = await confirmAction({
        title: t('TailscaleSetupWizard.confirm.exitNodeOff'),
        description: t('TailscaleSetupWizard.confirm.exitNodeOffBody'),
        confirmLabel: t('TailscaleSetupWizard.configure.turnOff'),
        destructive: true,
      });
      if (!ok) return;
    }
    onConfigure(changes);
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <Settings className="h-4 w-4" />
          {t('TailscaleSetupWizard.configure.title')}
        </CardTitle>
        <CardDescription>{t('TailscaleSetupWizard.configure.description')}</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit} className="space-y-4">
          <p className="text-sm text-muted-foreground">
            {exitNode === undefined ? t('TailscaleSetupWizard.configure.unknownNote') : t('TailscaleSetupWizard.configure.onlyChangesNote')}
          </p>
          <div className="space-y-2">
            <Label>{t('TailscaleSetupWizard.fields.hostname')}</Label>
            <Input aria-label={t('TailscaleSetupWizard.fields.hostname')}
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              className="font-mono text-sm"
              placeholder={status.hostname || 'freesdn-controller'}
            />
          </div>

          <SettingChoiceRow
            label={t('TailscaleSetupWizard.options.acceptRoutes.label')}
            description={t('TailscaleSetupWizard.options.acceptRoutes.description')}
            value={acceptRoutes}
            onChange={setAcceptRoutes}
          />

          <div className="space-y-3 rounded-lg border p-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 flex-1 basis-48 space-y-0.5">
                <Label className="text-sm">{t('TailscaleSetupWizard.options.advertiseRoutes.label')}</Label>
                <p className="text-xs text-muted-foreground">{t('TailscaleSetupWizard.options.advertiseRoutes.description')}</p>
              </div>
              <Select value={routesChoice} onValueChange={(v) => setRoutesChoice(v as 'keep' | 'set' | 'none')}>
                <SelectTrigger aria-label={t('TailscaleSetupWizard.options.advertiseRoutes.label')} className="w-40"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="keep">{t('TailscaleSetupWizard.configure.noChange')}</SelectItem>
                  <SelectItem value="set">{t('TailscaleSetupWizard.configure.setRoutes')}</SelectItem>
                  <SelectItem value="none">{t('TailscaleSetupWizard.configure.stopRoutes')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {routesChoice === 'set' && (
              <div className="space-y-1">
                <Input verbatim aria-label={t('TailscaleSetupWizard.configure.routesToAdvertise')}
                  value={advertiseRoutes}
                  onChange={(e) => setAdvertiseRoutes(e.target.value)}
                  className="font-mono text-sm"
                  placeholder="10.0.0.0/24, 192.168.1.0/24"
                />
                <p className="text-xs text-muted-foreground">{t('TailscaleSetupWizard.configure.setRoutesHelp')}</p>
              </div>
            )}
          </div>

          <SettingChoiceRow
            label={t('TailscaleSetupWizard.options.acceptDns.label')}
            description={t('TailscaleSetupWizard.options.acceptDns.description')}
            value={acceptDns}
            onChange={setAcceptDns}
          />

          <SettingChoiceRow
            label={t('TailscaleSetupWizard.options.exitNode.label')}
            description={t('TailscaleSetupWizard.options.exitNode.description')}
            note={exitNode === undefined
              ? t('TailscaleSetupWizard.configure.exitNodeOffNote')
              : exitNode === null
                ? t('TailscaleSetupWizard.configure.exitNodeUnknown')
                : exitNode
                  ? t('TailscaleSetupWizard.configure.exitNodeOn')
                  : t('TailscaleSetupWizard.configure.exitNodeOff')}
            value={advertiseExitNode}
            onChange={setAdvertiseExitNode}
            canTurnOff={exitNode === true || exitNode === null}
          />

          <SettingChoiceRow
            label={t('TailscaleSetupWizard.options.shieldsUp.label')}
            description={t('TailscaleSetupWizard.options.shieldsUp.description')}
            value={shieldsUp}
            onChange={setShieldsUp}
          />

          <Button type="submit" disabled={!mayWrite || isLoading || nothingToSend || (routesChoice === 'set' && routes.length === 0)} className="w-full">
            {isLoading ? (
              <>
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                {t('TailscaleSetupWizard.configure.applying')}
              </>
            ) : (
              <>
                <Settings className="mr-2 h-4 w-4" />
                {t('TailscaleSetupWizard.configure.apply')}
              </>
            )}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

// ─── Main Export: TailscaleSetupWizard ────────────────────────────────────────

export default function TailscaleSetupWizard() {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirmAction = useConfirm();
  const { t } = useTranslation('vpn');
  // The server's own rule for every change here (vpn.py).
  const mayWrite = useMayWrite('vpn:write');
  const [loginUrl, setLoginUrl] = useState<string | undefined>();
  const [remark, setRemark] = useState('');
  const [authMethod, setAuthMethod] = useState<'authkey' | 'browser'>('authkey');
  // Counts applied configurations: the form starts again at "No change" after each.
  const [configRound, setConfigRound] = useState(0);

  // ── Query: Tailscale setup status (polls every 5s) ──
  const {
    data: setupStatus,
    isLoading: statusLoading,
    isError: statusError,
    error: statusErrorValue,
    refetch: refetchStatus,
    dataUpdatedAt: statusUpdatedAt,
  } = useQuery({
    queryKey: ['tailscaleSetupStatus'],
    queryFn: async () => (await vpnApi.tailscale.setup.getStatus()).data,
    refetchInterval: (query) => query.state.data?.state === 'connected' ? 30000 : 5000,
  });

  // Clear login URL when state transitions to connected
  useEffect(() => {
    if (setupStatus?.state === 'connected') {
      setLoginUrl(undefined);
    }
  }, [setupStatus?.state]);

  // ── Mutations ──

  const startDaemonMutation = useMutation({
    mutationFn: async () => (await vpnApi.tailscale.setup.startDaemon()).data,
    onSuccess: (data) => {
      toast({ title: data.success ? t('TailscaleSetupWizard.toast.daemonStarted') : t('TailscaleSetupWizard.toast.startDaemonFailed'), description: data.message, variant: data.success ? undefined : 'destructive' });
      refetchStatus();
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.startDaemonFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const authKeyLoginMutation = useMutation({
    mutationFn: async (data: TailscaleAuthKeyLogin) => (await vpnApi.tailscale.setup.loginAuthKey(data)).data,
    onSuccess: (data) => {
      if (data.success) {
        const joined = t('TailscaleSetupWizard.toast.joinedTailnet', { hostname: data.hostname || 'freesdn-controller' });
        const extra = loginRemark(data.message, 'Tailscale connected successfully.');
        toast({ title: t('TailscaleSetupWizard.toast.connected'), description: extra ? `${joined} ${extra}` : joined });
        queryClient.invalidateQueries({ queryKey: ['tailscaleStatus'] });
      } else {
        toast({ title: t('TailscaleSetupWizard.toast.loginFailed'), description: data.message, variant: 'destructive' });
      }
      refetchStatus();
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.authFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const interactiveLoginMutation = useMutation({
    mutationFn: async (login: { hostname?: string; login_server?: string }) =>
      (await vpnApi.tailscale.setup.loginInteractive({ ...login, accept_routes: true })).data,
    onSuccess: (data) => {
      if (data.login_url) {
        setLoginUrl(data.login_url);
        setRemark(loginRemark(data.message, 'Open this URL in your browser to authorize this device.'));
        toast({ title: t('TailscaleSetupWizard.toast.loginUrlReady'), description: t('TailscaleSetupWizard.toast.loginUrlReadyDescription') });
      } else if (data.success) {
        toast({ title: t('TailscaleSetupWizard.toast.connected'), description: data.message });
      } else {
        toast({ title: t('TailscaleSetupWizard.toast.interactiveLoginFailed'), description: data.message, variant: 'destructive' });
      }
      refetchStatus();
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.interactiveLoginFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const configureMutation = useMutation({
    mutationFn: async (data: TailscaleConfigureRequest) => (await vpnApi.tailscale.setup.configure(data)).data,
    onSuccess: (data) => {
      if (data.success) setConfigRound((n) => n + 1);
      toast({ title: data.success ? t('TailscaleSetupWizard.toast.configured') : t('TailscaleSetupWizard.toast.configureFailed'), description: data.message, variant: data.success ? undefined : 'destructive' });
      refetchStatus();
      queryClient.invalidateQueries({ queryKey: ['tailscaleStatus'] });
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.configureFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: async () => (await vpnApi.tailscale.setup.disconnect()).data,
    onSuccess: (data) => {
      // The route answers 200 with success:false when the command failed: the node is still connected then.
      toast({ title: data.success ? t('TailscaleSetupWizard.toast.disconnected') : t('TailscaleSetupWizard.toast.disconnectFailed'), description: data.message, variant: data.success ? undefined : 'destructive' });
      refetchStatus();
      queryClient.invalidateQueries({ queryKey: ['tailscaleStatus'] });
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.disconnectFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const reconnectMutation = useMutation({
    mutationFn: async () => (await vpnApi.tailscale.setup.reconnect()).data,
    onSuccess: (data) => {
      toast({ title: data.success ? t('TailscaleSetupWizard.toast.reconnected') : t('TailscaleSetupWizard.toast.reconnectFailed'), description: data.message, variant: data.success ? undefined : 'destructive' });
      refetchStatus();
      queryClient.invalidateQueries({ queryKey: ['tailscaleStatus'] });
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.reconnectFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const logoutMutation = useMutation({
    mutationFn: async () => (await vpnApi.tailscale.setup.logout()).data,
    onSuccess: (data) => {
      toast({ title: data.success ? t('TailscaleSetupWizard.toast.loggedOut') : t('TailscaleSetupWizard.toast.logoutFailed'), description: data.message, variant: data.success ? undefined : 'destructive' });
      if (data.success) setLoginUrl(undefined);
      refetchStatus();
      queryClient.invalidateQueries({ queryKey: ['tailscaleStatus'] });
    },
    onError: (err: any) => {
      toast({ title: t('TailscaleSetupWizard.toast.logoutFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  // ── Loading state ──

  if (statusLoading && !setupStatus) {
    return (
      <Card className="p-12">
        <div className="flex flex-col items-center justify-center text-center">
          <Loader2 className="h-8 w-8 text-primary animate-spin mb-4" />
          <h3 className="text-lg font-semibold mb-2">{t('TailscaleSetupWizard.loading.title')}</h3>
          <p className="text-muted-foreground">{t('TailscaleSetupWizard.loading.description')}</p>
        </div>
      </Card>
    );
  }

  const forbidden = parseApiError(statusErrorValue).status === 403;
  if (!setupStatus || forbidden) {
    return (
      <Card className="p-12">
        <div className="flex flex-col items-center justify-center text-center">
          <AlertTriangle className="h-8 w-8 text-muted-foreground/50 mb-4" />
          <h3 className="text-lg font-semibold mb-2">{forbidden ? t('TailscaleSetupWizard.forbidden.title') : t('TailscaleSetupWizard.statusError.title')}</h3>
          <p className="max-w-md text-muted-foreground mb-4">{forbidden ? t('TailscaleSetupWizard.forbidden.description') : t('TailscaleSetupWizard.statusError.description')}</p>
          {!forbidden && (
            <Button variant="outline" onClick={() => refetchStatus()}>
              <RefreshCw className="mr-2 h-4 w-4" />
              {t('TailscaleSetupWizard.actions.retry')}
            </Button>
          )}
        </div>
      </Card>
    );
  }

  const state = setupStatus.state;
  const stale = <StaleReadBanner show={statusError} updatedAt={statusUpdatedAt} onRetry={() => void refetchStatus()} />;

  // ── Not Installed State ──
  if (state === 'not_installed') {
    return (
      <div className="space-y-4">
        {stale}
        <SetupStatusBanner status={setupStatus} />
        <Card className="p-8">
          <div className="flex flex-col items-center justify-center text-center">
            <Shield className="h-12 w-12 text-muted-foreground/50 mb-4" />
            <h3 className="text-lg font-semibold mb-2">{t('TailscaleSetupWizard.notInstalled.title')}</h3>
            <p className="text-muted-foreground max-w-md mb-4">
              {t('TailscaleSetupWizard.notInstalled.description')}
            </p>
            <code className="text-xs bg-muted rounded px-3 py-2 font-mono">
              docker compose build api && docker compose up -d api
            </code>
          </div>
        </Card>
      </div>
    );
  }

  // ── Daemon Stopped State ──
  if (state === 'daemon_stopped') {
    return (
      <div className="space-y-4">
        {stale}
        <SetupStatusBanner status={setupStatus} />
        <Card className="p-8">
          <div className="flex flex-col items-center justify-center text-center">
            <Power className="h-12 w-12 text-warning/50 mb-4" />
            <h3 className="text-lg font-semibold mb-2">{t('TailscaleSetupWizard.daemonStopped.title')}</h3>
            <p className="text-muted-foreground max-w-md mb-6">
              {t('TailscaleSetupWizard.daemonStopped.descriptionPrefix')}{' '}
              <code className="bg-muted px-1 rounded text-xs">tailscaled</code>{' '}
              {t('TailscaleSetupWizard.daemonStopped.descriptionSuffix')}
            </p>
            <Button
              size="lg"
              onClick={() => startDaemonMutation.mutate()}
              disabled={!mayWrite || startDaemonMutation.isPending}
            >
              {startDaemonMutation.isPending ? (
                <>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                  {t('TailscaleSetupWizard.daemonStopped.starting')}
                </>
              ) : (
                <>
                  <Zap className="mr-2 h-4 w-4" />
                  {t('TailscaleSetupWizard.daemonStopped.start')}
                </>
              )}
            </Button>
          </div>
        </Card>
      </div>
    );
  }

  // ── Disconnected (daemon running, node taken down) ──
  // A bare `tailscale up` on the server side: the node keeps its name, routes
  // and every other preference. Starting the daemon would not help; it runs.
  if (state === 'disconnected') {
    return (
      <div className="space-y-4">
        {stale}
        <SetupStatusBanner status={setupStatus} />
        <Card className="p-8">
          <div className="flex flex-col items-center justify-center text-center">
            <Power className="h-12 w-12 text-warning/50 mb-4" />
            <h3 className="text-lg font-semibold mb-2">{t('TailscaleSetupWizard.disconnected.title')}</h3>
            <p className="text-muted-foreground max-w-md mb-6">
              {t('TailscaleSetupWizard.disconnected.description')}
            </p>
            <Button
              size="lg"
              onClick={() => reconnectMutation.mutate()}
              disabled={!mayWrite || reconnectMutation.isPending}
            >
              {reconnectMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Wifi className="mr-2 h-4 w-4" />
              )}
              {reconnectMutation.isPending
                ? t('TailscaleSetupWizard.disconnected.reconnecting')
                : t('TailscaleSetupWizard.actions.reconnect')}
            </Button>
          </div>
        </Card>
      </div>
    );
  }

  // ── Waits for an administrator of the tailnet, or for Tailscale itself: nothing to do here ──
  if (state === 'needs_approval' || state === 'starting') {
    return (
      <div className="space-y-4">
        {stale}
        <SetupStatusBanner status={setupStatus} />
        <Card className="p-8">
          <div className="flex flex-col items-center justify-center text-center">
            {state === 'starting' ? (
              <Loader2 className="h-12 w-12 animate-spin text-info/50 mb-4" />
            ) : (
              <Key className="h-12 w-12 text-warning/50 mb-4" />
            )}
            <h3 className="text-lg font-semibold mb-2">{t(`TailscaleSetupWizard.waiting.${state}.title`)}</h3>
            <p className="text-muted-foreground max-w-md">{t(`TailscaleSetupWizard.waiting.${state}.description`)}</p>
          </div>
        </Card>
      </div>
    );
  }

  // ── Needs Login / Awaiting Auth ──
  if (state === 'needs_login' || state === 'awaiting_auth') {
    return (
      <div className="space-y-4">
        {stale}
        <SetupStatusBanner status={setupStatus} />

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Key className="h-5 w-5 text-primary" />
              {t('TailscaleSetupWizard.authenticate.title')}
            </CardTitle>
            <CardDescription>
              {t('TailscaleSetupWizard.authenticate.description')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Tabs value={authMethod} onValueChange={(v) => setAuthMethod(v as 'authkey' | 'browser')} className="w-full">
              <TabsList className="grid w-full grid-cols-2">
                <TabsTrigger value="authkey" className="flex items-center gap-1.5">
                  <Key className="h-3.5 w-3.5" />
                  {t('TailscaleSetupWizard.authenticate.authKeyTab')}
                </TabsTrigger>
                <TabsTrigger value="browser" className="flex items-center gap-1.5">
                  <Globe className="h-3.5 w-3.5" />
                  {t('TailscaleSetupWizard.authenticate.browserTab')}
                </TabsTrigger>
              </TabsList>

              <TabsContent value="authkey" className="mt-4">
                <AuthKeyLoginForm
                  onLogin={authKeyLoginMutation.mutate}
                  isLoading={authKeyLoginMutation.isPending}
                  offKeeps={setupStatus.advertise_exit_node !== undefined}
                />
              </TabsContent>

              <TabsContent value="browser" className="mt-4">
                <InteractiveLoginPanel
                  loginUrl={loginUrl || setupStatus.login_url}
                  remark={remark}
                  onStartLogin={(login) => interactiveLoginMutation.mutate(login)}
                  isLoading={interactiveLoginMutation.isPending}
                />
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>

        <Alert>
          <Info className="h-4 w-4" />
          <AlertDescription>
            <strong>{t('TailscaleSetupWizard.authKeyTip.label')}</strong> {t('TailscaleSetupWizard.authKeyTip.prefix')}{' '}
            <a href="https://login.tailscale.com/admin/settings/keys" target="_blank" rel="noopener noreferrer" className="underline">
              {t('TailscaleSetupWizard.adminConsole')}
              <ExternalLink className="ml-0.5 inline h-3 w-3 align-baseline" aria-hidden="true" />
              <NewTabHint />
            </a>
            {t('TailscaleSetupWizard.authKeyTip.suffix')}
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  // ── Connected State ──
  if (state === 'connected') {
    return (
      <div className="space-y-4">
        {stale}
        <SetupStatusBanner status={setupStatus} />
        <ConnectedInfoPanel status={setupStatus} />

        {/* Actions Bar */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Zap className="h-4 w-4" />
              {t('TailscaleSetupWizard.quickActions.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => refetchStatus()}
              >
                <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
                {t('TailscaleSetupWizard.quickActions.refreshStatus')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="text-warning hover:text-warning"
                onClick={async () => {
                  const ok = await confirmAction({
                    title: t('TailscaleSetupWizard.confirm.disconnect'),
                    description: t('TailscaleSetupWizard.confirm.disconnectBody'),
                    confirmLabel: t('TailscaleSetupWizard.quickActions.disconnect'),
                    destructive: true,
                  });
                  if (!ok) return;
                  disconnectMutation.mutate();
                }}
                disabled={!mayWrite || disconnectMutation.isPending}
              >
                {disconnectMutation.isPending ? (
                  <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                ) : (
                  <WifiOff className="mr-1.5 h-3.5 w-3.5" />
                )}
                {t('TailscaleSetupWizard.quickActions.disconnect')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="text-destructive hover:text-destructive"
                onClick={async () => {
                  const ok = await confirmAction({
                    title: t('TailscaleSetupWizard.confirm.logoutTitle'),
                    description: t('TailscaleSetupWizard.confirm.logoutBody'),
                    confirmLabel: t('TailscaleSetupWizard.quickActions.logout'),
                    destructive: true,
                  });
                  if (!ok) return;
                  logoutMutation.mutate();
                }}
                disabled={!mayWrite || logoutMutation.isPending}
              >
                {logoutMutation.isPending ? (
                  <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                ) : (
                  <LogOut className="mr-1.5 h-3.5 w-3.5" />
                )}
                {t('TailscaleSetupWizard.quickActions.logout')}
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Configuration */}
        <ConfigurePanel
          key={configRound}
          status={setupStatus}
          onConfigure={configureMutation.mutate}
          isLoading={configureMutation.isPending}
        />
      </div>
    );
  }

  // ── Error / Fallback ──
  return (
    <div className="space-y-4">
      {stale}
      <SetupStatusBanner status={setupStatus} />
      <Card className="p-8">
        <div className="flex flex-col items-center justify-center text-center">
          <AlertTriangle className="h-12 w-12 text-destructive/50 mb-4" />
          <h3 className="text-lg font-semibold mb-2">{t('TailscaleSetupWizard.unexpectedState.title')}</h3>
          <p className="text-muted-foreground max-w-md mb-2">
            {t('TailscaleSetupWizard.unexpectedState.descriptionPrefix')}{' '}
            <code className="bg-muted px-1 rounded text-xs">{state}</code>.
            {setupStatus.message && ` ${setupStatus.message}`}
          </p>
          <div className="flex gap-2 mt-4">
            <Button variant="outline" onClick={() => refetchStatus()}>
              <RefreshCw className="mr-2 h-4 w-4" />
              {t('TailscaleSetupWizard.actions.refresh')}
            </Button>
            <Button
              variant="outline"
              onClick={() => reconnectMutation.mutate()}
              disabled={!mayWrite || reconnectMutation.isPending}
            >
              {reconnectMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Wifi className="mr-2 h-4 w-4" />
              )}
              {t('TailscaleSetupWizard.actions.reconnect')}
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Firewall Management Page (Enterprise)
 *
 * Unified firewall management with URL-based tab routing.
 * Supports deep integration with OPNsense, pfSense, and MikroTik.
 *
 * Tabs:
 *   /firewall               → Dashboard
 *   /firewall/gateways      → Gateway integrations (CRUD)
 *   /firewall/rules         → Firewall rules (local DB)
 *   /firewall/nat-rules     → NAT translation rules
 *   /firewall/vpn           → VPN tunnels
 *   /firewall/ids           → IDS/IPS alerts
 *   /firewall/logs          → Firewall traffic logs
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { hostPort } from '@/lib/hostUrl';
import { useState, useCallback, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { gatewayHostValid, gatewayPortValid } from './gatewayAddress';
import { InsecureTlsWarning } from './InsecureTlsWarning';
import { useLocation, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  Shield,
  ShieldAlert,
  Network,
  Globe,
  Lock,
  AlertTriangle,
  Settings,
  MoreHorizontal,
  CheckCircle,
  XCircle,
  AlertCircle,
  Activity,
  RefreshCw,
  Plus,
  ArrowRight,
  Trash2,
  Edit,
  Eye,
  EyeOff,
  Server,
  Wifi,
  WifiOff,
  Ban,
  BarChart3,
  FileText,
  Zap,
  GitMerge,
  Loader2,
} from 'lucide-react';
import { useMayWrite, useMayWriteAt, useSiteLimited, useWritableSites, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label } from '@/components/ui/label';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { cn } from '@/lib/utils';
import { gatewayOnline } from '@/lib/gatewayOnline';
import { TypeBadge, typeAccent } from '@/components/ui/type-badge';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { StatsGrid } from '@/components/ui/stats-grid';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { useLoginToHost } from '@/hooks/useLoginToHost';
import { PageHeader } from '@/components/layout';
import {
  firewallApi,
  gatewayApi,
  throwIfSyncFailed,
  type GatewayConnection,
  type GatewayConnectionCreate,
  type GatewayTestRequest,
  type GatewayTestResponse,
  type GatewaySummary,
  type Site,
} from '@/lib/api';
import { GatewayAuthModePicker } from './GatewayAuthModePicker';
import {
  defaultGatewayAuthMode,
  gatewayAuthModes,
  gatewayCredentialPayload,
  gatewayCredentialsComplete,
  gatewayMoveSecretField,
  gatewayMoves,
  type GatewayAuthMode,
} from './gatewayCredentials';
import { forgetGatewayLists } from '@/lib/api/deviceLists';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { relativeTimeOrNever } from '@/lib/relativeTime';
import { passedTestToast, testResultLine } from './gatewayTestResultLine';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { PRESSABLE_FOCUS, opensPage } from '@/lib/pressable';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { vpnTypeLabel } from '@/lib/vpnType';
import { Checkbox } from '@/components/ui/checkbox';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { everySite } from '@/lib/api/everyRow';
import { useSyncFloor } from '@/hooks/useSyncFloor';
import { GATEWAY_SYNC_FLOOR, shortestIntervalText } from '@/lib/syncFloor';
// =============================================================================
// Types
// =============================================================================

interface FirewallRule {
  id: string;
  device_id?: string;
  name: string;
  rule_order: number;
  source_address: string;
  source_port?: string;
  dest_address: string;
  dest_port?: string;
  source_zone?: string;
  dest_zone?: string;
  protocol: string;
  action: 'allow' | 'deny' | 'reject' | 'log';
  is_enabled: boolean;
  hit_count: number;
  log_enabled?: boolean;
  description?: string;
  created_at?: string;
  updated_at?: string;
}

interface NATRule {
  id: string;
  device_id?: string;
  name: string;
  nat_type: 'snat' | 'dnat' | 'masquerade' | 'redirect';
  original_address: string;
  original_port?: string;
  translated_address: string;
  translated_port?: string;
  protocol: string;
  interface?: string;
  is_enabled: boolean;
  description?: string;
  created_at?: string;
}

interface VPNTunnel {
  id: string;
  device_id?: string;
  name: string;
  vpn_type: 'ipsec' | 'openvpn' | 'wireguard' | 'l2tp';
  status: 'up' | 'down' | 'connecting' | 'error';
  local_address?: string;
  local_subnets?: any;
  remote_address?: string;
  remote_subnets?: any;
  auth_type?: string;
  bytes_in?: number;
  bytes_out?: number;
  last_connected?: string;
  is_enabled?: boolean;
  description?: string;
  created_at?: string;
}

interface IDSAlert {
  id: string;
  device_id?: string;
  signature_id?: string;
  signature_name: string;
  category?: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  source_ip: string;
  dest_ip: string;
  source_port?: number;
  dest_port?: number;
  protocol?: string;
  action_taken?: string;
  timestamp: string;
  is_acknowledged: boolean;
  acknowledged_by?: string;
  acknowledged_at?: string;
}

interface FirewallLog {
  id: string;
  device_id?: string;
  rule_id?: string;
  timestamp: string;
  source_ip: string;
  source_port?: number;
  dest_ip: string;
  dest_port?: number;
  source_zone?: string;
  dest_zone?: string;
  protocol: string;
  action: string;
  bytes_sent?: number;
  bytes_received?: number;
  application?: string;
}

// =============================================================================
// Badge Components
// =============================================================================

function ActionBadge({ action }: { action: string }) {
  const { t } = useTranslation('firewall');
  const config: Record<string, { icon: typeof CheckCircle; label: string; className: string }> = {
    allow: { icon: CheckCircle, label: t('FirewallPage.action.allow'), className: 'bg-success/10 text-success border-success/20' },
    pass: { icon: CheckCircle, label: t('FirewallPage.action.pass'), className: 'bg-success/10 text-success border-success/20' },
    deny: { icon: XCircle, label: t('FirewallPage.action.deny'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    block: { icon: XCircle, label: t('FirewallPage.action.block'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    reject: { icon: Ban, label: t('FirewallPage.action.reject'), className: 'bg-warning/10 text-warning border-warning/20' },
    log: { icon: Eye, label: t('FirewallPage.action.log'), className: 'bg-info/10 text-info border-info/20' },
  };
  const { icon: Icon, label, className } = config[action] || config.deny;
  return (
    <Badge variant="outline" className={cn('gap-1', className)}>
      <Icon className="h-3 w-3" />
      {label}
    </Badge>
  );
}

function VPNStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('firewall');
  const config: Record<string, { icon: typeof CheckCircle; label: string; className: string }> = {
    up: { icon: CheckCircle, label: t('FirewallPage.vpnStatus.up'), className: 'bg-success/10 text-success border-success/20' },
    down: { icon: XCircle, label: t('FirewallPage.vpnStatus.down'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    connecting: { icon: Activity, label: t('FirewallPage.vpnStatus.connecting'), className: 'bg-info/10 text-info border-info/20 animate-pulse' },
    error: { icon: AlertCircle, label: t('FirewallPage.vpnStatus.error'), className: 'bg-warning/10 text-warning border-warning/20' },
  };
  const { icon: Icon, label, className } = config[status] || config.down;
  return (
    <Badge variant="outline" className={cn('gap-1', className)}>
      <Icon className="h-3 w-3" />
      {label}
    </Badge>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const { t } = useTranslation('firewall');
  const config: Record<string, { label: string; className: string }> = {
    critical: { label: t('FirewallPage.severity.critical'), className: 'bg-destructive text-destructive-foreground' },
    high: { label: t('FirewallPage.severity.high'), className: 'border border-destructive/30 bg-destructive/10 text-destructive' },
    medium: { label: t('FirewallPage.severity.medium'), className: 'bg-warning text-warning-foreground' },
    low: { label: t('FirewallPage.severity.low'), className: 'bg-info text-info-foreground' },
    info: { label: t('FirewallPage.severity.info'), className: 'bg-secondary text-secondary-foreground' },
  };
  const { label, className } = config[severity] || config.info;
  return <Badge className={className}>{label}</Badge>;
}

/** The vendor in its one brand colour (the shared registry; this page had its own, different colours). */
function VendorBadge({ vendor }: { vendor: string }) {
  return <TypeBadge type={vendor} hideIcon />;
}

function GatewayOnlineBadge({ gw }: { gw: GatewayConnection }) {
  const { t } = useTranslation('firewall');
  const online = gatewayOnline(gw);
  return (
    <Badge variant="outline" className={cn(
      'gap-1',
      online === null ? 'bg-muted text-muted-foreground' : online
        ? 'bg-success/10 text-success border-success/20'
        : 'bg-destructive/10 text-destructive border-destructive/20',
    )}>
      {online ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
      {t(`FirewallPage.status.${online === null ? 'unknown' : online ? 'online' : 'offline'}`)}
    </Badge>
  );
}

function SyncStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('firewall');
  const config: Record<string, { label: string; className: string }> = {
    success: { label: t('FirewallPage.syncStatus.success'), className: 'bg-success/10 text-success border-success/20' },
    failed: { label: t('FirewallPage.syncStatus.failed'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    syncing: { label: t('FirewallPage.syncStatus.syncing'), className: 'bg-info/10 text-info border-info/20 animate-pulse' },
    never: { label: t('FirewallPage.syncStatus.never'), className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
    idle: { label: t('FirewallPage.syncStatus.idle'), className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  };
  const { label, className } = config[status] || { label: status, className: '' };
  return <Badge variant="outline" className={className}>{label}</Badge>;
}

// =============================================================================
// Add Gateway Dialog
// =============================================================================

interface AddGatewayDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSubmit: (data: GatewayConnectionCreate) => void;
  onTestConnection: (data: GatewayTestRequest) => Promise<any>;
  isSubmitting: boolean;
  testResult: GatewayTestResponse | null;
  isTesting: boolean;
  sites: Site[];
}

const INITIAL_GATEWAY_FORM = {
  name: '',
  vendor: '' as '' | 'opnsense' | 'pfsense' | 'mikrotik' | 'openwrt',
  host: '',
  port: '443',
  verify_ssl: true,
  api_key: '',
  api_secret: '',
  username: '',
  password: '',
  description: '',
  sync_enabled: true,
  sync_interval_seconds: String(GATEWAY_SYNC_FLOOR),
  site_id: '',
};

function AddGatewayDialog({
  open,
  onOpenChange,
  onSubmit,
  onTestConnection,
  isSubmitting,
  testResult,
  isTesting,
  sites: allSites,
}: AddGatewayDialogProps) {
  const { t } = useTranslation('firewall');
  const sites = useWritableSites(allSites);
  // The server takes no gateway without a site from an account limited to sites.
  const siteLimited = useSiteLimited();
  const siteLabel = siteLimited ? t('FirewallPage.fields.siteLocation') : t('FirewallPage.fields.siteLocationOptional');

  const [form, setForm] = useState(INITIAL_GATEWAY_FORM);
  const [authMode, setAuthMode] = useState<GatewayAuthMode | null>(null);
  const [showSecret, setShowSecret] = useState(false);
  const [hasCurrentTest, setHasCurrentTest] = useState(false);

  // A successful create closes the dialog from its parent, without onOpenChange.
  useEffect(() => {
    // Opening starts on the site picked in the header (All Sites leaves it to the user).
    if (open) {
      const headerSite = useSiteStore.getState().selectedSiteId;
      if (headerSite) setForm((f) => (f.site_id ? f : { ...f, site_id: headerSite }));
    }
    if (!open) {
      setForm(INITIAL_GATEWAY_FORM);
      setAuthMode(null);
      setShowSecret(false);
      setHasCurrentTest(false);
    }
  }, [open]);

  // Clear form + credentials when dialog closes
  const handleDialogOpenChange = (v: boolean) => {
    onOpenChange(v);
    if (!v) { setForm(INITIAL_GATEWAY_FORM); setAuthMode(null); setShowSecret(false); }
  };

  const updateField = (field: string, value: string | boolean) => {
    setHasCurrentTest(false);
    if (field === 'vendor') setAuthMode(defaultGatewayAuthMode(String(value)));
    setForm((prev) => ({ ...prev, [field]: value }));
  };

  const changeAuthMode = (mode: GatewayAuthMode) => {
    setHasCurrentTest(false);
    setAuthMode(mode);
  };

  // Only the chosen credential set is sent; fields typed for another vendor
  // or mode never leave the browser (pfSense refuses a key with a user).
  const credentials = () => gatewayCredentialPayload(authMode, {
    apiKey: form.api_key,
    apiSecret: form.api_secret,
    username: form.username,
    password: form.password,
  });

  const handleTest = async () => {
    setHasCurrentTest(true);
    try {
      await onTestConnection({
        vendor: form.vendor as 'opnsense' | 'pfsense' | 'mikrotik' | 'openwrt',
        host: form.host.trim(),
        port: parseInt(form.port, 10) || 443,
        verify_ssl: form.verify_ssl,
        ...credentials(),
      });
    } catch {
      // The parent mutation reports the request error through its visible toast.
      setHasCurrentTest(false);
    }
  };

  const handleSubmit = () => {
    onSubmit({
      name: form.name,
      vendor: form.vendor,
      host: form.host.trim(),
      port: parseInt(form.port, 10) || 443,
      verify_ssl: form.verify_ssl,
      ...credentials(),
      description: form.description || undefined,
      sync_enabled: form.sync_enabled,
      sync_interval_seconds: parseInt(form.sync_interval_seconds, 10) || GATEWAY_SYNC_FLOOR,
      site_id: form.site_id || undefined,
    } as any);
  };

  const isValidHost = gatewayHostValid(form.host);
  const isValidPort = gatewayPortValid(form.port);
  const canTest = form.vendor && form.host.trim() && isValidHost && isValidPort;
  const canSubmit = form.name.trim() && form.vendor && form.host.trim() && isValidHost && isValidPort && (form.site_id || !siteLimited);

  return (
    <Dialog open={open} onOpenChange={handleDialogOpenChange}>
      <DialogContent className="sm:max-w-[580px] max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Server className="h-5 w-5" />
            {t('FirewallPage.addDialog.title')}
          </DialogTitle>
          <DialogDescription>
            {t('FirewallPage.addDialog.description')}
          </DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSubmit(); }}>

        <div className="grid gap-4 py-2">
          {/* Name */}
          <div className="grid gap-2">
            <Label htmlFor="gw_name">{t('FirewallPage.fields.name')}</Label>
            <Input
              id="gw_name"
              placeholder={t('FirewallPage.fields.namePlaceholder')}
              value={form.name}
              onChange={(e) => updateField('name', e.target.value)}
            />
          </div>

          {/* Vendor */}
          <div className="grid gap-2">
            <Label>{t('FirewallPage.fields.firewallSoftware')}</Label>
            <Select value={form.vendor} onValueChange={(v) => updateField('vendor', v)}>
              <SelectTrigger aria-label={t('FirewallPage.fields.firewallSoftware')}>
                <SelectValue placeholder={t('FirewallPage.fields.selectFirewallType')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="opnsense">
                  <div className="flex items-center gap-2">
                    <div className={cn('w-2 h-2 rounded-full bg-current', typeAccent('opnsense'))} aria-hidden="true" />
                    OPNsense
                  </div>
                </SelectItem>
                <SelectItem value="pfsense">
                  <div className="flex items-center gap-2">
                    <div className={cn('w-2 h-2 rounded-full bg-current', typeAccent('pfsense'))} aria-hidden="true" />
                    pfSense
                  </div>
                </SelectItem>
                <SelectItem value="mikrotik">
                  <div className="flex items-center gap-2">
                    <div className={cn('w-2 h-2 rounded-full bg-current', typeAccent('mikrotik'))} aria-hidden="true" />
                    MikroTik RouterOS
                  </div>
                </SelectItem>
                <SelectItem value="openwrt">
                  <div className="flex items-center gap-2">
                    <div className={cn('w-2 h-2 rounded-full bg-current', typeAccent('openwrt'))} aria-hidden="true" />
                    OpenWrt
                  </div>
                </SelectItem>
              </SelectContent>
            </Select>
          </div>

          {/* Connection */}
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
            <div className="sm:col-span-2 grid gap-2">
              <Label htmlFor="gw_host">{t('FirewallPage.fields.hostIp')}</Label>
              <Input
                id="gw_host"
                placeholder={t('FirewallPage.fields.hostPlaceholder')}
                value={form.host}
                onChange={(e) => updateField('host', e.target.value)}
                aria-invalid={form.host.trim() !== '' && !isValidHost}
              />
              {form.host.trim() !== '' && !isValidHost && <p className="text-xs text-destructive">{t('AddGatewayPage.credentials.hostError')}</p>}
            </div>
            <div className="grid gap-2">
              <Label htmlFor="gw_port">{t('FirewallPage.fields.port')}</Label>
              <Input
                id="gw_port"
                inputMode="numeric"
                placeholder="443"
                value={form.port}
                onChange={(e) => updateField('port', e.target.value)}
                aria-invalid={!isValidPort}
              />
              {!isValidPort && <p className="text-xs text-destructive">{t('AddGatewayPage.credentials.portError')}</p>}
            </div>
          </div>

          {/* Certificate verification is strict unless the operator opts out. */}
          <div className="grid gap-2">
            <div className="flex items-center gap-2">
              <Checkbox
                id="gw_ssl"
                checked={form.verify_ssl}
                onCheckedChange={(v) => updateField('verify_ssl', v === true)}
                aria-describedby={!form.verify_ssl ? 'gw_tls_warning' : undefined}
              />
              <Label htmlFor="gw_ssl">{t('FirewallPage.fields.verifySsl')}</Label>
            </div>
            {!form.verify_ssl && <InsecureTlsWarning id="gw_tls_warning" />}
          </div>

          {/* Credential set (pfSense: API key alone, or username + password) */}
          {form.vendor && (
            <GatewayAuthModePicker
              vendor={form.vendor}
              modes={gatewayAuthModes(form.vendor)}
              value={authMode}
              onChange={changeAuthMode}
            />
          )}

          {/* Credentials · API key alone (pfSense REST API v2) */}
          {authMode === 'api_key' && (
            <div className="grid gap-2">
              <Label htmlFor="gw_api_key">{t('FirewallPage.fields.apiKey')}</Label>
              <div className="relative">
                <Input
                  id="gw_api_key"
                  type={showSecret ? 'text' : 'password'}
                  autoComplete="new-password"
                  placeholder={t('GatewayCredentials.pfsenseApiKeyPlaceholder')}
                  value={form.api_key}
                  onChange={(e) => updateField('api_key', e.target.value)}
                  className="pr-10"
                />
                <Button aria-label={showSecret ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showSecret} type="button" variant="ghost" size="icon" className="absolute right-0 top-0 h-full px-3" onClick={() => setShowSecret(!showSecret)}>
                  {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </Button>
              </div>
            </div>
          )}

          {/* Credentials · OPNsense (API key + secret) */}
          {authMode === 'api_key_secret' && (
            <>
              <div className="grid gap-2">
                <Label htmlFor="gw_api_key">{t('FirewallPage.fields.apiKey')}</Label>
                <Input
                  id="gw_api_key"
                  placeholder={t('FirewallPage.fields.apiKeyPlaceholder')}
                  value={form.api_key}
                  onChange={(e) => updateField('api_key', e.target.value)}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="gw_api_secret">{t('FirewallPage.fields.apiSecret')}</Label>
                <div className="relative">
                  <Input
                    id="gw_api_secret"
                    type={showSecret ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder={t('FirewallPage.fields.apiSecretPlaceholder')}
                    value={form.api_secret}
                    onChange={(e) => updateField('api_secret', e.target.value)}
                    className="pr-10"
                  />
                  <Button aria-label={showSecret ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showSecret} type="button" variant="ghost" size="icon" className="absolute right-0 top-0 h-full px-3" onClick={() => setShowSecret(!showSecret)}>
                    {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </Button>
                </div>
              </div>
            </>
          )}

          {/* Credentials · username + password (MikroTik, OpenWrt, pfSense local user) */}
          {authMode === 'basic' && (
            <>
              <div className="grid gap-2">
                <Label htmlFor="gw_username">{t('FirewallPage.fields.username')}</Label>
                <Input
                  id="gw_username"
                  placeholder={t('FirewallPage.fields.usernamePlaceholder')}
                  value={form.username}
                  onChange={(e) => updateField('username', e.target.value)}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="gw_password">{t('FirewallPage.fields.password')}</Label>
                <div className="relative">
                  <Input
                    id="gw_password"
                    type={showSecret ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder={t('FirewallPage.fields.passwordPlaceholder')}
                    value={form.password}
                    onChange={(e) => updateField('password', e.target.value)}
                    className="pr-10"
                  />
                  <Button aria-label={showSecret ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showSecret} type="button" variant="ghost" size="icon" className="absolute right-0 top-0 h-full px-3" onClick={() => setShowSecret(!showSecret)}>
                    {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </Button>
                </div>
              </div>
            </>
          )}

          {/* Description */}
          <div className="grid gap-2">
            <Label htmlFor="gw_desc">{t('FirewallPage.fields.descriptionOptional')}</Label>
            <Input
              id="gw_desc"
              placeholder={t('FirewallPage.fields.descriptionPlaceholder')}
              value={form.description}
              onChange={(e) => updateField('description', e.target.value)}
            />
          </div>

          {/* Site assignment */}
          {sites.length > 0 && (
            <div className="grid gap-2">
              <Label>{siteLabel}</Label>
              <Select value={form.site_id} onValueChange={(v) => updateField('site_id', v === '__none__' ? '' : v)}>
                <SelectTrigger aria-label={siteLabel}>
                  <SelectValue placeholder={t('FirewallPage.fields.assignToSite')} />
                </SelectTrigger>
                <SelectContent>
                  {!siteLimited && <SelectItem value="__none__">{t('FirewallPage.fields.noSite')}</SelectItem>}
                  {sites.map((s) => (
                    <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                {t(siteLimited && !form.site_id ? 'FirewallPage.fields.siteNeeded' : 'FirewallPage.fields.siteBindHint')}
              </p>
            </div>
          )}

          {/* Test connection result */}
          {hasCurrentTest && !isTesting && testResult && (
            <Card className={cn(testResult.success ? 'border-success/50' : 'border-destructive/50')}>
              <CardContent noOffset className="py-3">
                <div className="flex items-center gap-2">
                  {testResult.success ? (
                    <CheckCircle className="h-5 w-5 text-success" />
                  ) : (
                    <XCircle className="h-5 w-5 text-destructive" />
                  )}
                  <div>
                    <p className="text-sm font-medium">{testResult.message}</p>
                    {testResult.hostname && (
                      <p className="text-xs text-muted-foreground">
                        {testResultLine(testResult)}
                      </p>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={handleTest} disabled={!canTest || isTesting}>
            {isTesting ? (
              <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <Zap className="h-4 w-4 mr-2" />
            )}
            {t('FirewallPage.actions.testConnection')}
          </Button>
          <Button type="submit" disabled={!canSubmit || isSubmitting}>
            {isSubmitting ? (
              <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <Plus className="h-4 w-4 mr-2" />
            )}
            {t('FirewallPage.actions.addGateway')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// =============================================================================
// Edit Gateway Dialog
// =============================================================================

interface EditGatewayDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  gateway: GatewayConnection;
  onSubmit: (id: string, data: import('@/lib/api').GatewayConnectionUpdate) => void;
  /** The saved gateway: its stored credentials, at its saved address. */
  onTestSaved: (id: string, overrides: { verify_ssl: boolean }) => Promise<{ data: GatewayTestResponse }>;
  /** What the form says: its address, with the credentials typed in it. Undefined when they were not to be sent there. */
  onTestForm: (data: GatewayTestRequest) => Promise<{ data: GatewayTestResponse } | undefined>;
  isSubmitting: boolean;
  sites: Site[];
}

/** Vendors whose adapter takes `settings.parent_interface` (adapter_settings.py), and the names it accepts. A name it
 *  does not accept is ignored without an answer, so the form checks it. */
const PARENT_INTERFACE_VENDORS = ['opnsense', 'pfsense', 'mikrotik', 'openwrt'];
const PARENT_INTERFACE_NAME = /^[A-Za-z0-9_.:-]{1,64}$/;
const storedParentInterface = (gateway: GatewayConnection): string =>
  typeof gateway.settings?.parent_interface === 'string' ? gateway.settings.parent_interface : '';

function EditGatewayDialog({
  open,
  onOpenChange,
  gateway,
  onSubmit,
  onTestSaved,
  onTestForm,
  isSubmitting,
  sites: allSites,
}: EditGatewayDialogProps) {
  const { t } = useTranslation('firewall');
  // The server moves a gateway only to a site the account may write to: any other answers "Gateway not found".
  const sites = useWritableSites(allSites);
  const syncFloor = useSyncFloor('gateway');
  const [form, setForm] = useState({
    name: gateway.name,
    host: gateway.host,
    port: String(gateway.port),
    verify_ssl: gateway.verify_ssl,
    api_key: '',
    api_secret: '',
    username: '',
    password: '',
    description: gateway.description || '',
    sync_enabled: gateway.sync_enabled,
    sync_interval_seconds: String(gateway.sync_interval_seconds),
    site_id: gateway.site_id || '',
    parent_interface: storedParentInterface(gateway),
  });

  // Reset form when gateway changes
  const gwId = gateway.id;
  const [lastGwId, setLastGwId] = useState(gwId);
  if (gwId !== lastGwId) {
    setLastGwId(gwId);
    setForm({
      name: gateway.name,
      host: gateway.host,
      port: String(gateway.port),
      verify_ssl: gateway.verify_ssl,
      api_key: '',
      api_secret: '',
      username: '',
      password: '',
      description: gateway.description || '',
      sync_enabled: gateway.sync_enabled,
      sync_interval_seconds: String(gateway.sync_interval_seconds),
      site_id: gateway.site_id || '',
      parent_interface: storedParentInterface(gateway),
    });
  }

  const [showSecret, setShowSecret] = useState(false);
  const authModes = gatewayAuthModes(gateway.vendor);
  const [chosenAuthMode, setAuthMode] = useState<GatewayAuthMode | null>(null);
  // A mode chosen for another gateway does not carry over.
  const authMode = chosenAuthMode && authModes.includes(chosenAuthMode)
    ? chosenAuthMode
    : defaultGatewayAuthMode(gateway.vendor);

  // The result of the test this dialog started, for what the form says now. A result of another gateway, of an
  // earlier visit or of values changed since is never shown as this one's.
  const [test, setTest] = useState<{ pending: boolean; result: GatewayTestResponse | null }>({ pending: false, result: null });
  const testRun = useRef(0);
  const forgetTest = () => {
    testRun.current += 1;
    setTest({ pending: false, result: null });
  };

  const updateField = (field: string, value: string | boolean) => {
    forgetTest();
    setForm((prev) => ({ ...prev, [field]: value }));
  };

  const changeAuthMode = (mode: GatewayAuthMode) => {
    forgetTest();
    setAuthMode(mode);
  };

  const typedCredentials = {
    apiKey: form.api_key,
    apiSecret: form.api_secret,
    username: form.username,
    password: form.password,
  };
  const moves = gatewayMoves(gateway, form.host, form.port);
  // The stored credentials are only ever sent to the saved address. A new address, or new credentials, is tested with
  // what is typed here, and that takes the whole set.
  const testsForm = moves || Object.keys(gatewayCredentialPayload(authMode, typedCredentials)).length > 0;
  const testNeedsCredentials = testsForm && !gatewayCredentialsComplete(authMode, typedCredentials);

  const handleTest = async () => {
    const run = testRun.current + 1;
    testRun.current = run;
    setTest({ pending: true, result: null });
    let result: GatewayTestResponse | null = null;
    try {
      const response = testsForm
        ? await onTestForm({
          vendor: gateway.vendor as GatewayTestRequest['vendor'],
          host: form.host.trim(),
          port: Number(form.port) || gateway.port,
          verify_ssl: form.verify_ssl,
          ...gatewayCredentialPayload(authMode, typedCredentials),
        })
        : await onTestSaved(gateway.id, { verify_ssl: form.verify_ssl });
      result = response?.data ?? null;
    } catch {
      // The page's mutation reports the request error in a toast.
    }
    if (testRun.current === run) setTest({ pending: false, result });
  };

  const hasParentInterface = PARENT_INTERFACE_VENDORS.includes(gateway.vendor);
  const parentInterface = form.parent_interface.trim();
  // One stored before this field existed is left alone until somebody changes it.
  const parentInterfaceOk = !hasParentInterface || parentInterface === storedParentInterface(gateway)
    || parentInterface === '' || PARENT_INTERFACE_NAME.test(parentInterface);

  const handleSubmit = () => {
    const data: Record<string, any> = {};
    if (form.name !== gateway.name) data.name = form.name;
    if (form.description !== (gateway.description || '')) data.description = form.description;
    if (form.host.trim() !== gateway.host) data.host = form.host.trim();
    // An emptied port keeps the stored one; gatewayPortValid() has refused anything that is not 1 to 65535.
    if (form.port.trim() && Number(form.port) !== gateway.port) data.port = Number(form.port);
    if (form.verify_ssl !== gateway.verify_ssl) data.verify_ssl = form.verify_ssl;
    if (form.sync_enabled !== gateway.sync_enabled) data.sync_enabled = form.sync_enabled;
    if (parseInt(form.sync_interval_seconds, 10) !== gateway.sync_interval_seconds)
      data.sync_interval_seconds = parseInt(form.sync_interval_seconds, 10);

    // Site assignment
    const newSiteId = form.site_id || null;
    const oldSiteId = gateway.site_id || null;
    if (newSiteId !== oldSiteId) data.site_id = newSiteId;

    // The API replaces the whole `settings` object, so the other settings go along.
    if (hasParentInterface && parentInterface !== storedParentInterface(gateway)) {
      const { parent_interface: _old, ...others } = gateway.settings ?? {};
      data.settings = parentInterface ? { ...others, parent_interface: parentInterface } : others;
    }

    // Only send credentials if user typed new ones, and only the chosen set
    Object.assign(data, gatewayCredentialPayload(authMode, typedCredentials));

    onSubmit(gateway.id, data);
  };

  const isValidHost = gatewayHostValid(form.host);
  const isValidPort = gatewayPortValid(form.port);
  // A move to a new host or port needs the chosen set's secret again (the backend answers 409 without it).
  const moveSecretField = gateway.has_credentials && moves
    ? gatewayMoveSecretField(authMode)
    : null;
  const moveSecretMissing = moveSecretField !== null && !({
    apiKey: form.api_key.trim(),
    apiSecret: form.api_secret.trim(),
    username: form.username.trim(),
    password: form.password,
  })[moveSecretField];
  const canSubmit = form.name.trim() && form.host.trim() && isValidHost && isValidPort && !moveSecretMissing
    && parentInterfaceOk;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[580px] max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Edit className="h-5 w-5" />
            {t('FirewallPage.editDialog.title', { name: gateway.name })}
          </DialogTitle>
          <DialogDescription>
            {t('FirewallPage.editDialog.description')}
          </DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSubmit(); }}>

        <div className="grid gap-4 py-2">
          {/* Name */}
          <div className="grid gap-2">
            <Label htmlFor="edit_gw_name">{t('FirewallPage.fields.name')}</Label>
            <Input
              id="edit_gw_name"
              placeholder={t('FirewallPage.fields.namePlaceholder')}
              value={form.name}
              onChange={(e) => updateField('name', e.target.value)}
            />
          </div>

          {/* Vendor (read-only) */}
          <div className="grid gap-2">
            <Label>{t('FirewallPage.fields.firewallSoftware')}</Label>
            <div className="flex items-center gap-2 p-2 border rounded-md bg-muted/50">
              <VendorBadge vendor={gateway.vendor} />
              <span className="text-sm text-muted-foreground">{t('FirewallPage.fields.cannotBeChanged')}</span>
            </div>
          </div>

          {/* Connection */}
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
            <div className="sm:col-span-2 grid gap-2">
              <Label htmlFor="edit_gw_host">{t('FirewallPage.fields.hostIp')}</Label>
              <Input
                id="edit_gw_host"
                placeholder={t('FirewallPage.fields.hostPlaceholder')}
                value={form.host}
                onChange={(e) => updateField('host', e.target.value)}
                aria-invalid={form.host.trim() !== '' && !isValidHost}
              />
              {form.host.trim() !== '' && !isValidHost && <p className="text-xs text-destructive">{t('AddGatewayPage.credentials.hostError')}</p>}
            </div>
            <div className="grid gap-2">
              <Label htmlFor="edit_gw_port">{t('FirewallPage.fields.port')}</Label>
              <Input
                id="edit_gw_port"
                inputMode="numeric"
                placeholder="443"
                value={form.port}
                onChange={(e) => updateField('port', e.target.value)}
                aria-invalid={!isValidPort}
              />
              {!isValidPort && <p className="text-xs text-destructive">{t('AddGatewayPage.credentials.portError')}</p>}
            </div>
          </div>

          {/* SSL */}
          <div className="grid gap-2">
            <div className="flex items-center gap-2">
              <Checkbox
                id="edit_gw_ssl"
                checked={form.verify_ssl}
                onCheckedChange={(v) => updateField('verify_ssl', v === true)}
                aria-describedby={!form.verify_ssl ? 'edit_gw_tls_warning' : undefined}
              />
              <Label htmlFor="edit_gw_ssl">{t('FirewallPage.fields.verifySsl')}</Label>
            </div>
            {!form.verify_ssl && <InsecureTlsWarning id="edit_gw_tls_warning" />}
          </div>

          {/* Credential set (pfSense: API key alone, or username + password) */}
          <GatewayAuthModePicker
            vendor={gateway.vendor}
            modes={authModes}
            value={authMode}
            onChange={changeAuthMode}
          />
          {authModes.length > 1 && (
            <p className="text-xs text-muted-foreground">{t('GatewayCredentials.editReplaceHint')}</p>
          )}
          {moveSecretField && (
            <p role="status" className={moveSecretMissing ? 'text-xs text-warning' : 'text-xs text-muted-foreground'}>
              {t(`FirewallPage.editDialog.moveNeedsSecret.${moveSecretField}`)}
            </p>
          )}

          {/* Credentials · API key alone (pfSense REST API v2) */}
          {authMode === 'api_key' && (
            <div className="grid gap-2">
              <Label htmlFor="edit_gw_api_key">{t('FirewallPage.fields.apiKey')}</Label>
              <div className="relative">
                <Input
                  id="edit_gw_api_key"
                  type={showSecret ? 'text' : 'password'}
                  autoComplete="new-password"
                  placeholder={t('FirewallPage.fields.apiKeyKeepPlaceholder')}
                  value={form.api_key}
                  onChange={(e) => updateField('api_key', e.target.value)}
                  className="pr-10"
                />
                <Button aria-label={showSecret ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showSecret} type="button" variant="ghost" size="icon" className="absolute right-0 top-0 h-full px-3" onClick={() => setShowSecret(!showSecret)}>
                  {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">{t('FirewallPage.fields.keepCurrentCredentials')}</p>
            </div>
          )}

          {/* Credentials · OPNsense (API key + secret) */}
          {authMode === 'api_key_secret' && (
            <>
              <div className="grid gap-2">
                <Label htmlFor="edit_gw_api_key">{t('FirewallPage.fields.apiKey')}</Label>
                <Input
                  id="edit_gw_api_key"
                  placeholder={t('FirewallPage.fields.apiKeyKeepPlaceholder')}
                  value={form.api_key}
                  onChange={(e) => updateField('api_key', e.target.value)}
                />
                <p className="text-xs text-muted-foreground">{t('FirewallPage.fields.keepCurrentCredentials')}</p>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="edit_gw_api_secret">{t('FirewallPage.fields.apiSecret')}</Label>
                <div className="relative">
                  <Input
                    id="edit_gw_api_secret"
                    type={showSecret ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder={t('FirewallPage.fields.apiSecretKeepPlaceholder')}
                    value={form.api_secret}
                    onChange={(e) => updateField('api_secret', e.target.value)}
                    className="pr-10"
                  />
                  <Button aria-label={showSecret ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showSecret} type="button" variant="ghost" size="icon" className="absolute right-0 top-0 h-full px-3" onClick={() => setShowSecret(!showSecret)}>
                    {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </Button>
                </div>
              </div>
            </>
          )}

          {/* Credentials · username + password (MikroTik, OpenWrt, pfSense local user) */}
          {authMode === 'basic' && (
            <>
              <div className="grid gap-2">
                <Label htmlFor="edit_gw_username">{t('FirewallPage.fields.username')}</Label>
                <Input
                  id="edit_gw_username"
                  placeholder={t('FirewallPage.fields.keepExistingPlaceholder')}
                  value={form.username}
                  onChange={(e) => updateField('username', e.target.value)}
                />
                <p className="text-xs text-muted-foreground">{t('FirewallPage.fields.keepCurrentCredentials')}</p>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="edit_gw_password">{t('FirewallPage.fields.password')}</Label>
                <div className="relative">
                  <Input
                    id="edit_gw_password"
                    type={showSecret ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder={t('FirewallPage.fields.keepExistingPlaceholder')}
                    value={form.password}
                    onChange={(e) => updateField('password', e.target.value)}
                    className="pr-10"
                  />
                  <Button aria-label={showSecret ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showSecret} type="button" variant="ghost" size="icon" className="absolute right-0 top-0 h-full px-3" onClick={() => setShowSecret(!showSecret)}>
                    {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </Button>
                </div>
              </div>
            </>
          )}

          {/* Description */}
          <div className="grid gap-2">
            <Label htmlFor="edit_gw_desc">{t('FirewallPage.fields.descriptionOptional')}</Label>
            <Input
              id="edit_gw_desc"
              placeholder={t('FirewallPage.fields.descriptionPlaceholder')}
              value={form.description}
              onChange={(e) => updateField('description', e.target.value)}
            />
          </div>

          {/* Site assignment */}
          {sites.length > 0 && (
            <div className="grid gap-2">
              <Label>{t('FirewallPage.fields.siteLocation')}</Label>
              <Select value={form.site_id || '__none__'} onValueChange={(v) => updateField('site_id', v === '__none__' ? '' : v)}>
                <SelectTrigger aria-label={t('FirewallPage.fields.siteLocation')}>
                  <SelectValue placeholder={t('FirewallPage.fields.assignToSite')} />
                </SelectTrigger>
                <SelectContent>
                  {/* The server keeps the site when none is sent. */}
                  {!gateway.site_id && <SelectItem value="__none__">{t('FirewallPage.fields.noSite')}</SelectItem>}
                  {sites.map((s) => (
                    <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                {t('FirewallPage.fields.siteBindHintOmada')}
              </p>
            </div>
          )}

          {/* The port or bridge new VLANs are made on */}
          {hasParentInterface && (
            <div className="grid gap-2">
              <Label htmlFor="edit_gw_parent">{t('FirewallPage.fields.parentInterface')}</Label>
              <Input
                id="edit_gw_parent"
                autoComplete="off"
                spellCheck={false}
                value={form.parent_interface}
                onChange={(e) => updateField('parent_interface', e.target.value)}
                aria-invalid={!parentInterfaceOk}
                aria-describedby="edit_gw_parent_hint"
              />
              {!parentInterfaceOk && (
                <p className="text-xs text-destructive">{t('FirewallPage.fields.parentInterfaceError')}</p>
              )}
              <p id="edit_gw_parent_hint" className="text-xs text-muted-foreground">
                {t('FirewallPage.fields.parentInterfaceHint')}
              </p>
            </div>
          )}

          {/* Sync settings */}
          <div className="grid gap-4 pt-2 border-t">
            <h3 className="text-sm font-semibold">{t('FirewallPage.fields.syncConfiguration')}</h3>
            <div className="flex items-center gap-2">
              <Checkbox
                id="edit_gw_sync"
                checked={form.sync_enabled}
                onCheckedChange={(v) => updateField('sync_enabled', v === true)}
              />
              <Label htmlFor="edit_gw_sync">{t('FirewallPage.fields.enableAutoSync')}</Label>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="edit_gw_interval">{t('FirewallPage.fields.syncInterval')}</Label>
              {/* The gateway API takes 30 to 86400 seconds; this field sent 10, -5 or an empty value as typed. */}
              <IntegerInput
                id="edit_gw_interval"
                min={30}
                max={86400}
                value={Number(form.sync_interval_seconds)}
                onValueChange={(n) => updateField('sync_interval_seconds', String(n))}
                disabled={!form.sync_enabled}
              />
              <p className="text-xs text-muted-foreground">
                {syncFloor === undefined
                  ? t('AddGatewayPage.configure.sync.intervalHelper')
                  : shortestIntervalText(syncFloor, t)}
              </p>
            </div>
          </div>

          {/* Test connection result */}
          {test.result && (
            <Card className={cn(test.result.success ? 'border-success/50' : 'border-destructive/50')}>
              <CardContent noOffset className="py-3">
                <div className="flex items-center gap-2">
                  {test.result.success ? (
                    <CheckCircle className="h-5 w-5 text-success" />
                  ) : (
                    <XCircle className="h-5 w-5 text-destructive" />
                  )}
                  <div>
                    <p className="text-sm font-medium">{test.result.message}</p>
                    {test.result.hostname && (
                      <p className="text-xs text-muted-foreground">
                        {testResultLine(test.result)}
                      </p>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
          {testNeedsCredentials && (
            <p id="edit_gw_test_hint" className="text-xs text-muted-foreground">
              {t(moves ? 'FirewallPage.editDialog.testNeedsCredentials' : 'FirewallPage.editDialog.testNeedsWholeSet')}
            </p>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button
            type="button"
            variant="outline"
            onClick={() => { void handleTest(); }}
            disabled={test.pending || !isValidHost || !isValidPort || testNeedsCredentials}
            aria-describedby={testNeedsCredentials ? 'edit_gw_test_hint' : undefined}
          >
            {test.pending ? (
              <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <Zap className="h-4 w-4 mr-2" />
            )}
            {t('FirewallPage.actions.testConnection')}
          </Button>
          <Button type="submit" disabled={!canSubmit || isSubmitting}>
            {isSubmitting ? (
              <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <Settings className="h-4 w-4 mr-2" />
            )}
            {t('FirewallPage.actions.saveChanges')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// =============================================================================

const TAB_PATHS: Record<string, string> = {
  dashboard: '/firewall',
  gateways: '/firewall/gateways',
  rules: '/firewall/rules',
  'nat-rules': '/firewall/nat-rules',
  vpn: '/firewall/vpn',
  ids: '/firewall/ids',
  logs: '/firewall/logs',
  orchestration: '/firewall/orchestration',
};

const PATH_TO_TAB: Record<string, string> = {};
for (const [tab, path] of Object.entries(TAB_PATHS)) {
  PATH_TO_TAB[path] = tab;
}

function resolveTabFromPath(pathname: string): string {
  const clean = pathname.replace(/\/+$/, '') || '/firewall';
  if (PATH_TO_TAB[clean]) return PATH_TO_TAB[clean];
  return 'dashboard';
}

// =============================================================================
// Utility
// =============================================================================

const timeAgo = (dateStr?: string | null): string => relativeTimeOrNever(dateStr);


function formatBytes(bytes?: number | null): string {
  if (!bytes) return '-';
  return formatByteSize(bytes, { fixed: true });
}

// =============================================================================
// Main Page
// =============================================================================

export default function FirewallPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('firewall');
  // The server's own rules: gateways (modules/firewall/gateway_api.py) and alerts (modules/firewall/api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const mayWriteAlerts = useMayWrite('firewall.manage_ids');
  // A gateway's row goes by its own site; deleting removes a record, which takes an "admin" level there.
  const mayWriteAt = useMayWriteAt();
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const [showAddGateway, setShowAddGateway] = useState(false);
  const [editingGateway, setEditingGateway] = useState<GatewayConnection | null>(null);
  const [vendorFilter, setVendorFilter] = useRememberedState<string>('vendorFilter', 'all');

  // Derive active tab from URL
  const activeTab = resolveTabFromPath(location.pathname);

  const handleTabChange = useCallback(
    (tab: string) => {
      navigate(TAB_PATHS[tab] || '/firewall');
    },
    [navigate],
  );

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ─────────────────────────────────────────────────────────────────
  // API Queries
  // ─────────────────────────────────────────────────────────────────

  // Gateways
  const { data: gatewaysRes, isLoading: gatewaysLoading, error: gatewaysLoadError, isError: gatewaysError, refetch: refetchGateways } = useQuery({
    queryKey: ['fw-gateways', { siteId: selectedSiteId }],
    queryFn: () => gatewayApi.getAll({ limit: 200, ...(selectedSiteId ? { site_id: selectedSiteId } : {}) }),
    refetchInterval: pollUntilFinal(30_000),
    staleTime: 10_000,
  });

  const { data: summaryRes, isLoading: summaryLoading, isError: summaryError, refetch: refetchSummary } = useQuery({
    queryKey: ['fw-gateways-summary', { siteId: selectedSiteId }],
    queryFn: () => gatewayApi.getSummary(selectedSiteId ? { site_id: selectedSiteId } : undefined),
    refetchInterval: pollUntilFinal(30_000),
  });

  const siteFilter = selectedSiteId ? { site_id: selectedSiteId } : {};
  // A list only the dashboard and its own tab show refreshes only there (the logs refreshed every 10 s behind every
  // tab). Rules, VPN and alert counts stay live: the page header shows them on every tab.
  const showsList = (tab: string) => activeTab === 'dashboard' || activeTab === tab;

  // Rules
  const { data: rulesRes, isLoading: rulesLoading, isFetching: rulesFetching, error: rulesLoadError, isError: rulesError, refetch: refetchRules } = useQuery({
    queryKey: ['fw-rules', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getRules({ limit: 500, ...siteFilter }),
    refetchInterval: pollUntilFinal(30_000),
  });

  // NAT
  const { data: natRes, isLoading: natLoading, isFetching: natFetching, error: natLoadError, isError: natError, refetch: refetchNat } = useQuery({
    queryKey: ['fw-nat', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getNATRules({ limit: 500, ...siteFilter }),
    refetchInterval: showsList('nat-rules') ? 30_000 : false,
  });

  // VPN
  const { data: vpnRes, isLoading: vpnLoading, isFetching: vpnFetching, error: vpnLoadError, isError: vpnError, refetch: refetchVpn } = useQuery({
    queryKey: ['fw-vpn', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getVPNTunnels({ limit: 200, ...siteFilter }),
    refetchInterval: pollUntilFinal(15_000),
  });

  const { data: vpnStatsRes, isLoading: vpnStatsLoading, isError: vpnStatsError, refetch: refetchVpnStats } = useQuery({
    queryKey: ['fw-vpn-stats', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getVPNStats(siteFilter),
    refetchInterval: pollUntilFinal(15_000),
  });

  // IDS
  const { data: alertsRes, isLoading: alertsLoading, isFetching: alertsFetching, error: alertsLoadError, isError: alertsError, refetch: refetchAlerts } = useQuery({
    queryKey: ['fw-alerts', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getAlerts({ limit: 500, ...siteFilter }),
    refetchInterval: showsList('ids') ? 15_000 : false,
  });

  const { data: alertStatsRes, isLoading: alertStatsLoading, isError: alertStatsError, refetch: refetchAlertStats } = useQuery({
    queryKey: ['fw-alert-stats', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getAlertStats(siteFilter),
    refetchInterval: pollUntilFinal(15_000),
  });

  // Logs
  const { data: logsRes, isLoading: logsLoading, isFetching: logsFetching, error: logsLoadError, isError: logsError, refetch: refetchLogs } = useQuery({
    queryKey: ['fw-logs', { siteId: selectedSiteId }],
    queryFn: () => firewallApi.getLogs({ limit: 200, ...siteFilter }),
    refetchInterval: showsList('logs') ? 10_000 : false,
  });

  // Sites (for gateway assignment dropdown)
  const { data: sitesData } = useQuery({
    queryKey: ['sites', 'names'],
    queryFn: everySite,
    staleTime: 60_000,
  });
  const sites: Site[] = sitesData?.items ?? [];

  // ─────────────────────────────────────────────────────────────────
  // Gateway Mutations
  // ─────────────────────────────────────────────────────────────────

  // The add and the edit dialog. One yes to a public address counts until the dialog closes.
  const { send: sendLogin, forget: forgetLogin } = useLoginToHost();
  const gatewayDialogOpen = showAddGateway || editingGateway !== null;
  useEffect(() => {
    if (!gatewayDialogOpen) forgetLogin();
  }, [gatewayDialogOpen, forgetLogin]);

  const createGatewayMutation = useMutation({
    mutationFn: (data: GatewayConnectionCreate) => sendLogin(data.host, (confirmed) => gatewayApi.create(data, confirmed)),
    onSuccess: (saved) => {
      if (!saved) return;
      forgetGatewayLists(queryClient);
      setShowAddGateway(false);
    },
    onError: (err: any) => {
      toast({ title: t('FirewallPage.toast.errorTitle'), description: getApiErrorMessage(err, t('FirewallPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const updateGatewayMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: import('@/lib/api').GatewayConnectionUpdate }) =>
      sendLogin(data.host ?? editingGateway?.host ?? '', (confirmed) => gatewayApi.update(id, data, confirmed)),
    onSuccess: (saved, { id }) => {
      if (!saved) return;
      forgetGatewayLists(queryClient);
      // The gateway's own page is cached for 5 minutes; without this it showed the old name and host.
      queryClient.invalidateQueries({ queryKey: ['gateways', id] });
      setEditingGateway(null);
    },
    onError: (err: any) => {
      toast({ title: t('FirewallPage.toast.errorTitle'), description: getApiErrorMessage(err, t('FirewallPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const deleteGatewayMutation = useMutation({
    mutationFn: (id: string) => gatewayApi.delete(id),
    onSuccess: () => forgetGatewayLists(queryClient),
    onError: (err: any) => {
      toast({ title: t('FirewallPage.toast.errorTitle'), description: getApiErrorMessage(err, t('FirewallPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const syncGatewayMutation = useMutation({
    // The sync runs inline; a failed one answers 200 with status "failed" and reads as failed.
    mutationFn: (id: string) => gatewayApi.triggerSync(id, false).then(throwIfSyncFailed),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['fw-gateways'] });
      toast({ title: t('FirewallPage.toast.syncDone') });
    },
    onError: (err: any) => {
      queryClient.invalidateQueries({ queryKey: ['fw-gateways'] });
      toast({ title: t('FirewallPage.toast.syncFailed'), description: getApiErrorMessage(err, t('FirewallPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const testConnectionMutation = useMutation({
    mutationFn: (data: GatewayTestRequest) => sendLogin(data.host, (confirmed) => gatewayApi.testConnection(data, confirmed)),
    onError: (err: any) => {
      toast({ title: t('FirewallPage.toast.errorTitle'), description: getApiErrorMessage(err, t('FirewallPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const testExistingMutation = useMutation({
    mutationFn: ({ id, overrides }: { id: string; overrides?: { verify_ssl?: boolean } }) =>
      gatewayApi.testExisting(id, overrides),
    onSuccess: (res) => {
      const r = res.data;
      if (r.success) {
        toast(passedTestToast(t('FirewallPage.toast.connectionOk'), { ...r, hostname: r.hostname || t('FirewallPage.toast.gatewayFallback') }));
      } else {
        toast({ title: t('FirewallPage.toast.connectionFailed'), description: r.message, variant: 'destructive' });
      }
      queryClient.invalidateQueries({ queryKey: ['fw-gateways'] });
    },
    onError: (err: any) => {
      toast({ title: t('FirewallPage.toast.testFailed'), description: getApiErrorMessage(err, t('FirewallPage.toast.connectionTestFailed')), variant: 'destructive' });
    },
  });

  // ─────────────────────────────────────────────────────────────────
  // IDS Mutations
  // ─────────────────────────────────────────────────────────────────

  const acknowledgeMutation = useMutation({
    mutationFn: (id: string) => firewallApi.acknowledgeAlert(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['fw-alerts'] });
      queryClient.invalidateQueries({ queryKey: ['fw-alert-stats'] });
    },
    onError: (err: any) => {
      toast({ title: t('FirewallPage.toast.errorTitle'), description: getApiErrorMessage(err, t('FirewallPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  // ─────────────────────────────────────────────────────────────────
  // Derived data
  // ─────────────────────────────────────────────────────────────────

  const rawGateways = gatewaysRes?.data;
  const gateways: GatewayConnection[] = Array.isArray(rawGateways) ? rawGateways : rawGateways?.items ?? [];
  const gatewaysTotal = Array.isArray(rawGateways) ? gateways.length : rawGateways?.total ?? gateways.length;
  const summary: GatewaySummary | null = summaryRes?.data ?? null;
  const rawRules = rulesRes?.data;
  const rules: FirewallRule[] = Array.isArray(rawRules) ? rawRules : rawRules?.items ?? [];
  const rawNat = natRes?.data;
  const natRules: NATRule[] = Array.isArray(rawNat) ? rawNat : rawNat?.items ?? [];
  // The rules, NAT and log reads are capped (500, 500, 200); a reply's total says how many the server holds.
  const rulesTotal = Array.isArray(rawRules) ? rules.length : rawRules?.total ?? rules.length;
  const natTotal = Array.isArray(rawNat) ? natRules.length : rawNat?.total ?? natRules.length;
  const rawVpn = vpnRes?.data;
  const vpnTunnels: VPNTunnel[] = Array.isArray(rawVpn) ? rawVpn : rawVpn?.items ?? [];
  const vpnTotal = Array.isArray(rawVpn) ? vpnTunnels.length : rawVpn?.total ?? vpnTunnels.length;
  const vpnStats = vpnStatsRes?.data ?? { total: vpnTunnels.length, up: 0, down: 0, error: 0 };
  const rawAlerts = alertsRes?.data;
  const alerts: IDSAlert[] = Array.isArray(rawAlerts) ? rawAlerts : rawAlerts?.items ?? [];
  const alertsTotal = Array.isArray(rawAlerts) ? alerts.length : rawAlerts?.total ?? alerts.length;
  const alertStats = alertStatsRes?.data ?? {
    total: alerts.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unacknowledged: alerts.filter((a) => !a.is_acknowledged).length,
  };
  const rawLogs = logsRes?.data;
  const logs: FirewallLog[] = Array.isArray(rawLogs) ? rawLogs : rawLogs?.items ?? [];
  const logsTotal = Array.isArray(rawLogs) ? logs.length : rawLogs?.total ?? logs.length;

  // A count whose answer has not arrived reads "-", not 0: a header of zeros while the replies are on their way
  // said "no gateways, no rules" about a busy firewall. A read that failed has no answer either (2026-12-08: a
  // failed stats read showed 0 tunnels up and 0 critical alerts).
  const countOrPending = (loading: boolean, value: number): number | string => (loading ? '-' : value);
  // Rules, NAT, VPN, IDS and logs are FreeSDN's own tables, and no gateway sync fills them: without a single record a
  // count says nothing about the gateways, so it is no number either.
  const recordCount = (unknown: boolean, records: number, value: number): number | string =>
    (unknown || records === 0 ? '-' : value);
  const ownRecords = t('FirewallPage.records.card');
  const vpnRecords = vpnStats.total ?? vpnTunnels.length;
  const alertRecords = alertStats.total ?? alerts.length;
  const notSynced = (
    <>
      {t('FirewallPage.records.notSynced')}{' '}
      <Button variant="link" className="h-auto p-0 align-baseline whitespace-normal text-left" onClick={() => navigate(TAB_PATHS.gateways)}>
        {t('FirewallPage.records.gatewaysLink')}
      </Button>
    </>
  );
  const vpnStatsUnknown = vpnStatsLoading || vpnStatsError;
  const alertStatsUnknown = alertStatsLoading || alertStatsError;

  const hasQueryError =
    gatewaysError || rulesError || natError || vpnError || alertsError || logsError || summaryError || vpnStatsError || alertStatsError;

  // Filtered gateways (vendor dropdown only · text search handled by DataTable)
  const filteredGateways = vendorFilter === 'all'
    ? gateways
    : gateways.filter((gw) => gw.vendor === vendorFilter);

  // ─────────────────────────────────────────────────────────────────
  // Gateway Columns
  // ─────────────────────────────────────────────────────────────────

  const gatewayColumns: DataTableColumn<GatewayConnection>[] = [
    {
      id: 'name',
      header: t('FirewallPage.gatewayColumns.gateway'),
      cell: (gw) => (
        <div className="flex items-center gap-3">
          <div className={cn('p-2 rounded-lg', gw.is_online ? 'bg-success/10' : 'bg-muted')}>
            <Server className={cn('h-4 w-4', gw.is_online ? 'text-success' : 'text-muted-foreground')} />
          </div>
          <div>
            <div className="font-medium">{gw.name}</div>
            <div className="text-sm text-muted-foreground">
              {gw.detected_hostname || gw.host}
              {gw.detected_version && ` · ${/^\d/.test(gw.detected_version) ? 'v' : ''}${gw.detected_version}`}
            </div>
          </div>
        </div>
      ),
    },
    {
      id: 'vendor',
      header: t('FirewallPage.gatewayColumns.type'),
      cell: (gw) => <VendorBadge vendor={gw.vendor} />,
    },
    {
      id: 'site',
      header: t('FirewallPage.gatewayColumns.site'),
      cell: (gw) => {
        if (!gw.site_id) return <span className="text-sm text-muted-foreground">-</span>;
        const site = sites.find((s) => s.id === gw.site_id);
        return <span className="text-sm">{site?.name ?? '-'}</span>;
      },
    },
    {
      id: 'host',
      header: t('FirewallPage.gatewayColumns.address'),
      cell: (gw) => <code className="text-sm">{hostPort(gw.host, gw.port)}</code>,
    },
    {
      id: 'status',
      header: t('FirewallPage.gatewayColumns.status'),
      cell: (gw) => (
        <GatewayOnlineBadge gw={gw} />
      ),
    },
    {
      id: 'sync',
      header: t('FirewallPage.gatewayColumns.sync'),
      cell: (gw) => <SyncStatusBadge status={gw.sync_status} />,
    },
    {
      id: 'last_seen',
      header: t('FirewallPage.gatewayColumns.lastSeen'),
      cell: (gw) => <span className="text-sm text-muted-foreground">{timeAgo(gw.last_seen_at)}</span>,
    },
    {
      id: 'actions',
      header: '',
      cell: (gw) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button aria-label={t('common:moreActions')} title={t('common:moreActions')} variant="ghost" size="icon"><MoreHorizontal className="h-4 w-4" /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={() => navigate(`/firewall/gateways/${gw.id}`)}>
              <Eye className="h-4 w-4 mr-2" />{t('FirewallPage.actions.viewDetails')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('firewall.manage_rules', gw.site_id)} onClick={() => setEditingGateway(gw)}>
              <Edit className="h-4 w-4 mr-2" />{t('FirewallPage.actions.editGateway')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('firewall.manage_rules', gw.site_id) || syncGatewayMutation.isPending} onClick={() => syncGatewayMutation.mutate(gw.id)}>
              <RefreshCw className="h-4 w-4 mr-2" />{t('FirewallPage.actions.syncNow')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('firewall.view', gw.site_id, 'write') || testExistingMutation.isPending} onClick={() => testExistingMutation.mutate({ id: gw.id })}>
              <Zap className="h-4 w-4 mr-2" />{t('FirewallPage.actions.testConnection')}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              className="text-destructive focus:text-destructive"
              disabled={!mayWriteAt('firewall.manage_rules', gw.site_id, 'admin')}
              onClick={async () => {
                const ok = await confirm({
                  title: t('FirewallPage.confirm.deleteGatewayTitle', { name: gw.name }),
                  description: t('FirewallPage.confirm.deleteGatewayBody'),
                  items: [gw.name],
                  confirmLabel: t('FirewallPage.confirm.deleteGatewayAction'),
                  destructive: true,
                });
                if (ok) deleteGatewayMutation.mutate(gw.id);
              }}
            >
              <Trash2 className="h-4 w-4 mr-2" />{t('FirewallPage.actions.delete')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  // ─────────────────────────────────────────────────────────────────
  // Rule Columns
  // ─────────────────────────────────────────────────────────────────

  const ruleColumns: DataTableColumn<FirewallRule>[] = [
    {
      id: 'rule_order',
      header: '#',
      cell: (rule) => <span className="font-mono text-sm">{rule.rule_order}</span>,
    },
    {
      id: 'name',
      header: t('FirewallPage.ruleColumns.rule'),
      cell: (rule) => (
        <div>
          <div className="font-medium">{rule.name}</div>
          {rule.description && <div title={rule.description} className="text-xs text-muted-foreground truncate max-w-xs">{rule.description}</div>}
        </div>
      ),
    },
    {
      id: 'source',
      header: t('FirewallPage.ruleColumns.source'),
      cell: (rule) => (
        <div className="flex items-center gap-2">
          <Globe className="h-3.5 w-3.5 text-muted-foreground" />
          <code className="text-sm">{rule.source_address || 'any'}</code>
          {rule.source_port && <span className="text-muted-foreground text-xs">:{rule.source_port}</span>}
        </div>
      ),
    },
    {
      id: 'arrow',
      header: '',
      cell: () => <ArrowRight className="h-4 w-4 text-muted-foreground" />,
    },
    {
      id: 'destination',
      header: t('FirewallPage.ruleColumns.destination'),
      cell: (rule) => (
        <div className="flex items-center gap-2">
          <Server className="h-3.5 w-3.5 text-muted-foreground" />
          <code className="text-sm">{rule.dest_address || 'any'}</code>
          {rule.dest_port && <span className="text-muted-foreground text-xs">:{rule.dest_port}</span>}
        </div>
      ),
    },
    {
      id: 'protocol',
      header: t('FirewallPage.ruleColumns.protocol'),
      cell: (rule) => <Badge variant="secondary">{(rule.protocol || 'ANY').toUpperCase()}</Badge>,
    },
    {
      id: 'action',
      header: t('FirewallPage.ruleColumns.action'),
      cell: (rule) => <ActionBadge action={rule.action} />,
    },
    {
      id: 'enabled',
      header: t('FirewallPage.ruleColumns.status'),
      cell: (rule) => (
        <Badge variant="outline" className={cn(
          rule.is_enabled ? 'bg-success/10 text-success' : 'bg-muted-foreground/10 text-muted-foreground',
        )}>
          {rule.is_enabled ? t('FirewallPage.status.enabled') : t('FirewallPage.status.disabled')}
        </Badge>
      ),
    },
    {
      id: 'hits',
      header: t('FirewallPage.ruleColumns.hits'),
      cell: (rule) => <span className="text-sm font-mono text-muted-foreground">{rule.hit_count?.toLocaleString(formatLocale()) ?? 0}</span>,
    },
    {
      id: 'actions',
      header: '',
      cell: () => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button aria-label={t('common:moreActions')} title={t('common:moreActions')} variant="ghost" size="icon"><MoreHorizontal className="h-4 w-4" /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {/* Read-only since 2026-12-08 (owner): the rule book is being retired, so its rows are neither edited
                nor deleted here; a later release removes the tab. */}
            <DropdownMenuItem onClick={() => navigate('/firewall/logs')}><Eye className="h-4 w-4 mr-2" />{t('FirewallPage.actions.viewLogs')}</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  // ─────────────────────────────────────────────────────────────────
  // NAT Columns
  // ─────────────────────────────────────────────────────────────────

  const natColumns: DataTableColumn<NATRule>[] = [
    {
      id: 'name',
      header: t('FirewallPage.natColumns.rule'),
      cell: (rule) => (
        <div>
          <div className="font-medium">{rule.name}</div>
          {rule.description && <div title={rule.description} className="text-xs text-muted-foreground truncate max-w-xs">{rule.description}</div>}
        </div>
      ),
    },
    {
      id: 'type',
      header: t('FirewallPage.natColumns.type'),
      cell: (rule) => (
        <Badge variant="secondary" className="uppercase">{rule.nat_type}</Badge>
      ),
    },
    {
      id: 'original',
      header: t('FirewallPage.natColumns.original'),
      cell: (rule) => (
        <div>
          <code className="text-sm">{rule.original_address}</code>
          {rule.original_port && <span className="text-muted-foreground text-xs">:{rule.original_port}</span>}
        </div>
      ),
    },
    {
      id: 'arrow',
      header: '',
      cell: () => <ArrowRight className="h-4 w-4 text-muted-foreground" />,
    },
    {
      id: 'translated',
      header: t('FirewallPage.natColumns.translated'),
      cell: (rule) => (
        <div>
          <code className="text-sm">{rule.translated_address}</code>
          {rule.translated_port && <span className="text-muted-foreground text-xs">:{rule.translated_port}</span>}
        </div>
      ),
    },
    {
      id: 'protocol',
      header: t('FirewallPage.natColumns.protocol'),
      cell: (rule) => <Badge variant="secondary">{(rule.protocol || 'ANY').toUpperCase()}</Badge>,
    },
    {
      id: 'interface',
      header: t('FirewallPage.natColumns.interface'),
      cell: (rule) => <span className="text-sm text-muted-foreground">{rule.interface || '-'}</span>,
    },
    {
      id: 'enabled',
      header: t('FirewallPage.natColumns.status'),
      cell: (rule) => (
        <Badge variant="outline" className={cn(
          rule.is_enabled ? 'bg-success/10 text-success' : 'bg-muted-foreground/10 text-muted-foreground',
        )}>
          {rule.is_enabled ? t('FirewallPage.status.enabled') : t('FirewallPage.status.disabled')}
        </Badge>
      ),
    },
  ];

  // ─────────────────────────────────────────────────────────────────
  // VPN Columns
  // ─────────────────────────────────────────────────────────────────

  const vpnColumns: DataTableColumn<VPNTunnel>[] = [
    {
      id: 'name',
      header: t('FirewallPage.vpnColumns.tunnel'),
      cell: (tunnel) => (
        <div className="flex items-center gap-3">
          <div className={cn('p-2 rounded-lg', tunnel.status === 'up' ? 'bg-success/10' : 'bg-muted')}>
            <Lock className={cn('h-4 w-4', tunnel.status === 'up' ? 'text-success' : 'text-muted-foreground')} />
          </div>
          <div>
            <div className="font-medium">{tunnel.name}</div>
            <div className="text-sm text-muted-foreground">{vpnTypeLabel(tunnel.vpn_type)}</div>
          </div>
        </div>
      ),
    },
    {
      id: 'local',
      header: t('FirewallPage.vpnColumns.local'),
      cell: (tunnel) => {
        const subnets = Array.isArray(tunnel.local_subnets) ? tunnel.local_subnets.join(', ') : tunnel.local_subnets;
        return <code className="text-sm">{subnets || tunnel.local_address || '-'}</code>;
      },
    },
    {
      id: 'remote',
      header: t('FirewallPage.vpnColumns.remote'),
      cell: (tunnel) => {
        const subnets = Array.isArray(tunnel.remote_subnets) ? tunnel.remote_subnets.join(', ') : tunnel.remote_subnets;
        return (
          <div>
            <code className="text-sm">{subnets || '-'}</code>
            {tunnel.remote_address && <div className="text-xs text-muted-foreground">{tunnel.remote_address}</div>}
          </div>
        );
      },
    },
    {
      id: 'status',
      header: t('FirewallPage.vpnColumns.status'),
      cell: (tunnel) => <VPNStatusBadge status={tunnel.status} />,
    },
    {
      id: 'traffic',
      header: t('FirewallPage.vpnColumns.traffic'),
      cell: (tunnel) => (
        <div className="text-sm text-muted-foreground">
          <span className="text-success">↓{formatBytes(tunnel.bytes_in)}</span>
          {' / '}
          <span className="text-info">↑{formatBytes(tunnel.bytes_out)}</span>
        </div>
      ),
    },
    {
      id: 'uptime',
      header: t('FirewallPage.vpnColumns.connected'),
      cell: (tunnel) => (
        <span className="text-sm text-muted-foreground">
          {tunnel.last_connected ? timeAgo(tunnel.last_connected) : '-'}
        </span>
      ),
    },
    // NOTE: VPN per-row actions (View Traffic / Settings) intentionally
    // omitted, there is no VPN-traffic detail view or VPN-tunnel edit dialog
    // yet, and the dropdown items were dead no-ops. Traffic is already shown
    // inline in the `traffic` column. Re-add when those views exist.
  ];

  // ─────────────────────────────────────────────────────────────────
  // Alert Columns
  // ─────────────────────────────────────────────────────────────────

  const alertColumns: DataTableColumn<IDSAlert>[] = [
    {
      id: 'severity',
      header: t('FirewallPage.alertColumns.severity'),
      cell: (a) => <SeverityBadge severity={a.severity} />,
    },
    {
      id: 'time',
      header: t('FirewallPage.alertColumns.time'),
      cell: (a) => <span className="text-sm text-muted-foreground">{formatDateTime(new Date(a.timestamp))}</span>,
    },
    {
      id: 'alert',
      header: t('FirewallPage.alertColumns.alert'),
      cell: (a) => (
        <div>
          <div className="font-medium">{a.signature_name}</div>
          {a.category && <div className="text-xs text-muted-foreground">{a.category}</div>}
        </div>
      ),
    },
    {
      id: 'source',
      header: t('FirewallPage.alertColumns.source'),
      cell: (a) => (
        <div>
          <code className="text-sm">{a.source_ip}</code>
          {a.source_port && <span className="text-xs text-muted-foreground">:{a.source_port}</span>}
        </div>
      ),
    },
    {
      id: 'destination',
      header: t('FirewallPage.alertColumns.destination'),
      cell: (a) => (
        <div>
          <code className="text-sm">{a.dest_ip}</code>
          {a.dest_port && <span className="text-xs text-muted-foreground">:{a.dest_port}</span>}
        </div>
      ),
    },
    {
      id: 'status',
      header: t('FirewallPage.alertColumns.status'),
      cell: (a) => (
        a.is_acknowledged ? (
          <Badge variant="outline" className="bg-muted-foreground/10 text-muted-foreground">{t('FirewallPage.alertStatus.acknowledged')}</Badge>
        ) : (
          <Badge variant="outline" className="bg-warning/10 text-warning border-warning/20">{t('FirewallPage.alertStatus.open')}</Badge>
        )
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (a) => (
        <div className="flex items-center gap-2">
          {!a.is_acknowledged && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => acknowledgeMutation.mutate(a.id)}
              disabled={!mayWriteAlerts || acknowledgeMutation.isPending}
            >
              {acknowledgeMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('FirewallPage.actions.acknowledge')}
            </Button>
          )}
        </div>
      ),
    },
  ];

  // ─────────────────────────────────────────────────────────────────
  // Log Columns
  // ─────────────────────────────────────────────────────────────────

  const logColumns: DataTableColumn<FirewallLog>[] = [
    {
      id: 'time',
      header: t('FirewallPage.logColumns.time'),
      cell: (l) => <span className="text-sm text-muted-foreground font-mono">{formatDateTime(new Date(l.timestamp))}</span>,
    },
    {
      id: 'action',
      header: t('FirewallPage.logColumns.action'),
      cell: (l) => <ActionBadge action={l.action} />,
    },
    {
      id: 'protocol',
      header: t('FirewallPage.logColumns.proto'),
      cell: (l) => <Badge variant="secondary">{(l.protocol || 'ANY').toUpperCase()}</Badge>,
    },
    {
      id: 'source',
      header: t('FirewallPage.logColumns.source'),
      cell: (l) => (
        <div>
          <code className="text-sm">{l.source_ip}</code>
          {l.source_port && <span className="text-xs text-muted-foreground">:{l.source_port}</span>}
          {l.source_zone && <div className="text-xs text-muted-foreground">{l.source_zone}</div>}
        </div>
      ),
    },
    {
      id: 'destination',
      header: t('FirewallPage.logColumns.destination'),
      cell: (l) => (
        <div>
          <code className="text-sm">{l.dest_ip}</code>
          {l.dest_port && <span className="text-xs text-muted-foreground">:{l.dest_port}</span>}
          {l.dest_zone && <div className="text-xs text-muted-foreground">{l.dest_zone}</div>}
        </div>
      ),
    },
    {
      id: 'bytes',
      header: t('FirewallPage.logColumns.bytes'),
      cell: (l) => (
        <div className="text-sm text-muted-foreground font-mono">
          {(l.bytes_sent || l.bytes_received)
            ? <><span className="text-success">↓{formatBytes(l.bytes_received)}</span>{' / '}<span className="text-info">↑{formatBytes(l.bytes_sent)}</span></>
            : '-'
          }
        </div>
      ),
    },
  ];

  // ─────────────────────────────────────────────────────────────────
  // Tab: Dashboard
  // ─────────────────────────────────────────────────────────────────

  const renderDashboard = () => (
    <div className="space-y-6">
      {/* Gateway summary */}
      <div>
        <h2 className="text-lg font-semibold mb-3">{t('FirewallPage.dashboard.gatewayIntegrations')}</h2>
        {gateways.length === 0 && gatewaysLoading ? (
          <Skeleton className="h-24 w-full" />
        ) : gateways.length === 0 && gatewaysError ? (
          <ErrorState variant="card" error={gatewaysLoadError} onRetry={() => void refetchGateways()} />
        ) : gateways.length === 0 ? (
          <Card>
            <CardContent noOffset className="py-4">
              <EmptyState
                icon={Server}
                title={t('FirewallPage.dashboard.emptyTitle')}
                description={t('FirewallPage.dashboard.emptyDescription')}
                action={mayWrite ? { label: t('FirewallPage.actions.addGateway'), onClick: () => setShowAddGateway(true) } : undefined}
              />
            </CardContent>
          </Card>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {gateways.slice(0, 6).map((gw) => (
              <Card
                key={gw.id}
                className={cn('cursor-pointer hover:border-primary/50 transition-colors', PRESSABLE_FOCUS)}
                {...opensPage(`/firewall/gateways/${gw.id}`, navigate)}
              >
                <CardContent noOffset>
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <div className={cn('p-2 rounded-lg', gw.is_online ? 'bg-success/10' : 'bg-muted')}>
                        <Server className={cn('h-4 w-4', gw.is_online ? 'text-success' : 'text-muted-foreground')} />
                      </div>
                      <div>
                        <p className="font-medium">{gw.name}</p>
                        <p className="text-xs text-muted-foreground">{gw.detected_hostname || gw.host}</p>
                      </div>
                    </div>
                    <VendorBadge vendor={gw.vendor} />
                  </div>
                  <div className="flex items-center justify-between text-sm">
                    <GatewayOnlineBadge gw={gw} />
                    <span className="text-muted-foreground">
                      {gw.detected_version}
                    </span>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        )}
        {gateways.length > 6 && (
          <Button variant="link" size="sm" className="mt-2" onClick={() => handleTabChange('gateways')}>
            {t('common:ConfirmDialog.moreItems', { count: gateways.length - 6 })}
          </Button>
        )}
      </div>

      {/* Quick stats grid */}
      <div>
        <h2 className="text-lg font-semibold mb-3">{t('FirewallPage.dashboard.securityOverview')}</h2>
        <StatsGrid
          columns={4}
          stats={[
            { title: t('FirewallPage.stats.firewallRules'), value: recordCount(rulesLoading || rulesError, rulesTotal, rulesTotal), icon: Shield, variant: 'primary', description: ownRecords },
            { title: t('FirewallPage.stats.natRules'), value: recordCount(natLoading || natError, natTotal, natTotal), icon: Network, variant: 'primary', description: ownRecords },
            {
              title: t('FirewallPage.stats.vpnConnected'),
              value: recordCount(vpnStatsUnknown, vpnRecords, vpnStats.up ?? vpnTunnels.filter((t) => t.status === 'up').length),
              description: ownRecords,
              icon: Lock,
              variant: 'success',
            },
            {
              title: t('FirewallPage.stats.idsAlerts'),
              value: recordCount(alertStatsUnknown, alertRecords, alertStats.unacknowledged ?? 0),
              description: ownRecords,
              icon: ShieldAlert,
              variant: (alertStats.critical ?? 0) > 0 ? 'destructive' : 'warning',
            },
          ]}
        />
      </div>

      {/* Recent alerts */}
      {alerts.length > 0 && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle>{t('FirewallPage.dashboard.recentAlerts')}</CardTitle>
          </CardHeader>
            <DataTable
              data={alerts.filter((a) => !a.is_acknowledged).slice(0, 5)}
              columns={alertColumns}
              searchable={false}
              itemName={t('FirewallPage.itemNames.alerts')}
              embedded
            />
        </Card>
      )}

      {/* Recent logs */}
      {logs.length > 0 && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle>{t('FirewallPage.dashboard.recentTraffic')}</CardTitle>
          </CardHeader>
            <DataTable
              data={logs.slice(0, 10)}
              columns={logColumns}
              searchable={false}
              itemName={t('FirewallPage.itemNames.logEntries')}
              embedded
            />
        </Card>
      )}
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Tab: Gateways
  // ─────────────────────────────────────────────────────────────────

  const renderGateways = () => (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <Select value={vendorFilter} onValueChange={setVendorFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.vendor')} className="w-auto min-w-[220px] max-w-[280px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('FirewallPage.vendorFilter.all')}</SelectItem>
            <SelectItem value="opnsense">OPNsense</SelectItem>
            <SelectItem value="pfsense">pfSense</SelectItem>
            <SelectItem value="mikrotik">MikroTik</SelectItem>
            <SelectItem value="openwrt">OpenWrt</SelectItem>
          </SelectContent>
        </Select>
        <Button disabled={!mayWrite} onClick={() => setShowAddGateway(true)}>
          <Plus className="h-4 w-4 mr-2" />
          {t('FirewallPage.actions.addGateway')}
        </Button>
      </div>

      {/* Summary cards */}
      {summary && (
        <StatsGrid
          columns={4}
          stats={[
            { title: t('FirewallPage.stats.totalGateways'), value: summary.total_gateways, icon: Server, variant: 'primary' },
            { title: t('FirewallPage.stats.online'), value: summary.online, icon: Wifi, variant: 'success' },
            {
              title: t('FirewallPage.stats.offline'),
              value: summary.offline,
              icon: WifiOff,
              variant: summary.offline > 0 ? 'destructive' : 'default',
            },
            {
              title: t('FirewallPage.stats.syncOk'),
              value: summary.sync_success,
              description: summary.sync_failed > 0 ? t('FirewallPage.stats.syncFailed', { count: summary.sync_failed }) : undefined,
              icon: CheckCircle,
              variant: summary.sync_failed > 0 ? 'warning' : 'success',
            },
          ]}
        />
      )}

      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('FirewallPage.gateways.title')}</CardTitle>
        </CardHeader>
        <ListCapNote shown={gateways.length} total={gatewaysTotal} className="px-6 pb-2" />
        <DataTable
          data={filteredGateways}
          columns={gatewayColumns}
          isLoading={gatewaysLoading}
          error={gatewaysLoadError}
          onRetry={() => void refetchGateways()}
          searchable
          searchPlaceholder={t('FirewallPage.gateways.searchPlaceholder')}
          itemName={t('FirewallPage.itemNames.gateways')}
          embedded
        />
      </Card>
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Tab: Rules
  // ─────────────────────────────────────────────────────────────────

  const renderRules = () => (
    <div className="space-y-6">
      <Card className="border-border/50">
        <CardHeader className="pb-4 flex flex-row items-center justify-between gap-4">
          <div>
            <CardTitle>{t('FirewallPage.rules.title')}</CardTitle>
            {/* These rows are FreeSDN-only records (firewall.rules: nothing syncs them from a device or pushes them;
                main agent, 2026-12-08). A gateway's own rules live on its detail page's rules tab, behind staging. */}
            <CardDescription>
              {t('FirewallPage.rules.recordOnly')} {t('FirewallPage.rules.readOnly')}{' '}
              <Button variant="link" className="h-auto p-0 align-baseline whitespace-normal text-left" onClick={() => navigate(TAB_PATHS.gateways)}>
                {t('FirewallPage.rules.gatewayRulesLink')}
              </Button>
            </CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => refetchRules()} disabled={rulesFetching}>
            <RefreshCw className={cn('h-4 w-4 mr-2', rulesFetching && 'animate-spin')} />
            {t('FirewallPage.actions.refresh')}
          </Button>
        </CardHeader>
        <ListCapNote shown={rules.length} total={rulesTotal} className="px-6 pb-2" />
        <DataTable
          data={rules}
          columns={ruleColumns}
          isLoading={rulesLoading}
          error={rulesLoadError}
          onRetry={() => void refetchRules()}
          searchable
          searchPlaceholder={t('FirewallPage.rules.searchPlaceholder')}
          itemName={t('FirewallPage.itemNames.firewallRules')}
          embedded
        />
      </Card>
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Tab: NAT
  // ─────────────────────────────────────────────────────────────────

  const renderNAT = () => (
    <div className="space-y-6">
      <Card className="border-border/50">
        <CardHeader className="pb-4 flex flex-row items-center justify-between gap-4">
          <div>
            <CardTitle>{t('FirewallPage.nat.title')}</CardTitle>
            <CardDescription>{notSynced}</CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => refetchNat()} disabled={natFetching}>
            <RefreshCw className={cn('h-4 w-4 mr-2', natFetching && 'animate-spin')} />
            {t('FirewallPage.actions.refresh')}
          </Button>
        </CardHeader>
        <ListCapNote shown={natRules.length} total={natTotal} className="px-6 pb-2" />
        <DataTable
          data={natRules}
          columns={natColumns}
          isLoading={natLoading}
          error={natLoadError}
          onRetry={() => void refetchNat()}
          searchable
          searchPlaceholder={t('FirewallPage.nat.searchPlaceholder')}
          itemName={t('FirewallPage.itemNames.natRules')}
          embedded
        />
      </Card>
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Tab: VPN
  // ─────────────────────────────────────────────────────────────────

  const renderVPN = () => (
    <div className="space-y-6">
      {/* VPN stats */}
      <StatsGrid
        columns={4}
        isLoading={vpnStatsLoading}
        stats={[
          { title: t('FirewallPage.stats.totalTunnels'), value: recordCount(vpnStatsUnknown, vpnRecords, vpnRecords), icon: Lock, variant: 'primary' },
          {
            title: t('FirewallPage.stats.connected'),
            value: recordCount(vpnStatsUnknown, vpnRecords, vpnStats.up ?? vpnTunnels.filter((t) => t.status === 'up').length),
            icon: CheckCircle,
            variant: 'success',
          },
          {
            title: t('FirewallPage.stats.disconnected'),
            value: recordCount(vpnStatsUnknown, vpnRecords, vpnStats.down ?? vpnTunnels.filter((t) => t.status === 'down').length),
            icon: XCircle,
            variant: 'destructive',
          },
          {
            title: t('FirewallPage.stats.errors'),
            value: recordCount(vpnStatsUnknown, vpnRecords, vpnStats.error ?? vpnTunnels.filter((t) => t.status === 'error').length),
            icon: AlertCircle,
            variant: (vpnStats.error ?? 0) > 0 ? 'destructive' : 'warning',
          },
        ]}
      />

      <Card className="border-border/50">
        <CardHeader className="pb-4 flex flex-row items-center justify-between gap-4">
          <div>
            <CardTitle>{t('FirewallPage.vpn.title')}</CardTitle>
            <CardDescription>{t('FirewallPage.vpn.description')}</CardDescription>
            <CardDescription>{notSynced}</CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => refetchVpn()} disabled={vpnFetching}>
            <RefreshCw className={cn('h-4 w-4 mr-2', vpnFetching && 'animate-spin')} />
            {t('FirewallPage.actions.refresh')}
          </Button>
        </CardHeader>
        <ListCapNote shown={vpnTunnels.length} total={vpnTotal} className="px-6 pb-2" />
        <DataTable
          data={vpnTunnels}
          columns={vpnColumns}
          isLoading={vpnLoading}
          error={vpnLoadError}
          onRetry={() => void refetchVpn()}
          searchable
          searchPlaceholder={t('FirewallPage.vpn.searchPlaceholder')}
          itemName={t('FirewallPage.itemNames.vpnTunnels')}
          embedded
        />
      </Card>
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Tab: IDS
  // ─────────────────────────────────────────────────────────────────

  const renderIDS = () => (
    <div className="space-y-6">
      {/* Alert stats */}
      <StatsGrid
        columns={5}
        isLoading={alertStatsLoading}
        stats={[
          { title: t('FirewallPage.stats.totalAlerts'), value: recordCount(alertStatsUnknown, alertRecords, alertStats.total), icon: ShieldAlert, variant: 'warning' },
          {
            title: t('FirewallPage.stats.critical'),
            value: recordCount(alertStatsUnknown, alertRecords, alertStats.critical ?? 0),
            icon: AlertTriangle,
            variant: (alertStats.critical ?? 0) > 0 ? 'destructive' : 'default',
          },
          { title: t('FirewallPage.stats.high'), value: recordCount(alertStatsUnknown, alertRecords, alertStats.high ?? 0), icon: AlertCircle, variant: 'warning' },
          { title: t('FirewallPage.stats.medium'), value: recordCount(alertStatsUnknown, alertRecords, alertStats.medium ?? 0), icon: AlertCircle, variant: 'warning' },
          { title: t('FirewallPage.stats.unacknowledged'), value: recordCount(alertStatsUnknown, alertRecords, alertStats.unacknowledged ?? 0), icon: Eye, variant: 'primary' },
        ]}
      />

      <Card className="border-border/50">
        <CardHeader className="pb-4 flex flex-row items-center justify-between gap-4">
          <div>
            <CardTitle>{t('FirewallPage.ids.title')}</CardTitle>
            <CardDescription>{t('FirewallPage.ids.description')}</CardDescription>
            <CardDescription>{notSynced}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => refetchAlerts()} disabled={alertsFetching}>
              <RefreshCw className={cn('h-4 w-4 mr-2', alertsFetching && 'animate-spin')} />
              {t('FirewallPage.actions.refresh')}
            </Button>
          </div>
        </CardHeader>
        <ListCapNote shown={alerts.length} total={alertsTotal} className="px-6 pb-2" />
        <DataTable
          data={alerts}
          columns={alertColumns}
          isLoading={alertsLoading}
          error={alertsLoadError}
          onRetry={() => void refetchAlerts()}
          searchable
          searchPlaceholder={t('FirewallPage.ids.searchPlaceholder')}
          itemName={t('FirewallPage.itemNames.idsAlerts')}
          embedded
        />
      </Card>
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Tab: Logs
  // ─────────────────────────────────────────────────────────────────

  const renderLogs = () => (
    <div className="space-y-6">
      <Card className="border-border/50">
        <CardHeader className="pb-4 flex flex-row items-center justify-between gap-4">
          <div>
            <CardTitle>{t('FirewallPage.logs.title')}</CardTitle>
            <CardDescription>{notSynced}</CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => refetchLogs()} disabled={logsFetching}>
            <RefreshCw className={cn('h-4 w-4 mr-2', logsFetching && 'animate-spin')} />
            {t('FirewallPage.actions.refresh')}
          </Button>
        </CardHeader>
        <ListCapNote shown={logs.length} total={logsTotal} className="px-6 pb-2" />
        <DataTable
          data={logs}
          columns={logColumns}
          isLoading={logsLoading}
          error={logsLoadError}
          onRetry={() => void refetchLogs()}
          searchable
          searchPlaceholder={t('FirewallPage.logs.searchPlaceholder')}
          itemName={t('FirewallPage.itemNames.logEntries')}
          embedded
        />
      </Card>
    </div>
  );

  // ─────────────────────────────────────────────────────────────────
  // Render
  // ─────────────────────────────────────────────────────────────────

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Shield}
        title={t('FirewallPage.header.title')}
        subtitle={t('FirewallPage.header.subtitle')}
        onRefresh={() =>
          Promise.all([
            refetchGateways(),
            refetchSummary(),
            refetchRules(),
            refetchNat(),
            refetchVpn(),
            refetchVpnStats(),
            refetchAlerts(),
            refetchAlertStats(),
            refetchLogs(),
          ])
        }
        refreshing={gatewaysLoading}
        primaryAction={{
          label: t('FirewallPage.actions.addGateway'),
          icon: Plus,
          onClick: () => setShowAddGateway(true),
          disabled: !mayWrite,
        }}
      />

      <ViewOnlyNote show={!mayWrite && !mayWriteAlerts} />

      {hasQueryError && (
        <Card className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('FirewallPage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      {/* Top-level summary stats */}
      <StatsGrid
        columns={5}
        stats={[
          {
            title: t('FirewallPage.stats.gateways'),
            value: countOrPending((summaryLoading || summaryError) && (gatewaysLoading || gatewaysError), summary?.total_gateways ?? gateways.length),
            icon: Server,
            variant: 'primary',
          },
          {
            title: t('FirewallPage.stats.online'),
            value: countOrPending((summaryLoading || summaryError) && (gatewaysLoading || gatewaysError), summary?.online ?? gateways.filter((g) => g.is_online).length),
            icon: Wifi,
            variant: 'success',
          },
          {
            title: t('FirewallPage.stats.rules'),
            value: recordCount(rulesLoading || rulesError, rulesTotal, rulesTotal),
            description: ownRecords,
            icon: Shield,
            variant: 'primary',
          },
          {
            title: t('FirewallPage.stats.vpnUp'),
            value: recordCount(vpnStatsUnknown, vpnRecords, vpnStats.up ?? vpnTunnels.filter((t) => t.status === 'up').length),
            description: ownRecords,
            icon: Lock,
            variant: 'success',
          },
          {
            title: t('FirewallPage.stats.idsAlerts'),
            value: recordCount(alertStatsUnknown, alertRecords, alertStats.unacknowledged ?? 0),
            description: ownRecords,
            icon: ShieldAlert,
            variant: (alertStats.critical ?? 0) > 0 ? 'destructive' : 'warning',
          },
        ]}
      />

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={handleTabChange}>
        <TabsList>
          <TabsTrigger value="dashboard" className="gap-1.5">
            <BarChart3 className="h-4 w-4" />
            {t('FirewallPage.tabs.dashboard')}
          </TabsTrigger>
          <TabsTrigger value="gateways" className="gap-1.5">
            <Server className="h-4 w-4" />
            {t('FirewallPage.tabs.gateways')}
            {gateways.length > 0 && (
              <Badge variant="secondary" className="ml-1 h-5 min-w-5 p-0 flex items-center justify-center text-xs">
                {gateways.length}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="rules" className="gap-1.5">
            <Shield className="h-4 w-4" />
            {t('FirewallPage.tabs.rules')}
          </TabsTrigger>
          <TabsTrigger value="nat-rules" className="gap-1.5">
            <Network className="h-4 w-4" />
            {t('FirewallPage.tabs.nat')}
          </TabsTrigger>
          <TabsTrigger value="vpn" className="gap-1.5">
            <Lock className="h-4 w-4" />
            {t('FirewallPage.tabs.vpn')}
          </TabsTrigger>
          <TabsTrigger value="ids" className="gap-1.5 relative">
            <ShieldAlert className="h-4 w-4" />
            {t('FirewallPage.tabs.ids')}
            {(alertStats.unacknowledged ?? 0) > 0 && (
              <Badge variant="destructive" className="ml-1 h-5 min-w-5 p-0 flex items-center justify-center text-xs">
                {alertStats.unacknowledged > 99 ? '99+' : alertStats.unacknowledged}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="logs" className="gap-1.5">
            <FileText className="h-4 w-4" />
            {t('FirewallPage.tabs.logs')}
          </TabsTrigger>
          {/* Orchestration is a page of its own (TAB_PATHS), with no panel here for the tab to point at. */}
          <TabsTrigger value="orchestration" className="gap-1.5" aria-controls={undefined}>
            <GitMerge className="h-4 w-4" />
            {t('FirewallPage.tabs.orchestration')}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="dashboard" className="mt-6">{renderDashboard()}</TabsContent>
        <TabsContent value="gateways" className="mt-6">{renderGateways()}</TabsContent>
        <TabsContent value="rules" className="mt-6">{renderRules()}</TabsContent>
        <TabsContent value="nat-rules" className="mt-6">{renderNAT()}</TabsContent>
        <TabsContent value="vpn" className="mt-6">{renderVPN()}</TabsContent>
        <TabsContent value="ids" className="mt-6">{renderIDS()}</TabsContent>
        <TabsContent value="logs" className="mt-6">{renderLogs()}</TabsContent>
      </Tabs>

      {/* ─── Add Gateway Dialog ───────────────────────────────── */}
      <AddGatewayDialog
        open={showAddGateway}
        onOpenChange={setShowAddGateway}
        onSubmit={(data) => createGatewayMutation.mutate(data)}
        onTestConnection={(data) => testConnectionMutation.mutateAsync(data)}
        isSubmitting={createGatewayMutation.isPending}
        testResult={testConnectionMutation.data?.data ?? null}
        isTesting={testConnectionMutation.isPending}
        sites={sites}
      />

      {/* ─── Edit Gateway Dialog ──────────────────────────────── */}
      {editingGateway && (
        <EditGatewayDialog
          open={!!editingGateway}
          onOpenChange={(open) => { if (!open) setEditingGateway(null); }}
          gateway={editingGateway}
          onSubmit={(id, data) => updateGatewayMutation.mutate({ id, data })}
          onTestSaved={(id, overrides) => testExistingMutation.mutateAsync({ id, overrides })}
          onTestForm={(data) => testConnectionMutation.mutateAsync(data)}
          isSubmitting={updateGatewayMutation.isPending}
          sites={sites}
        />
      )}

    </div>
  );
}

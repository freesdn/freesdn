// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise WiFi Networks Management
 *
 * Full-featured SSID management: list, create, edit, toggle, delete,
 * detail view with tabbed settings, security info, band badges, etc.
 */

import { useState, useMemo, useCallback, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  RefreshCw,
  Plus,
  Pencil,
  Trash2,
  Wifi,
  WifiOff,
  MoreHorizontal,
  Eye,
  EyeOff,
  Lock,
  Shield,
  Users,
  Signal,
  Power,
  PowerOff,
  Radio,
  Globe,
  ChevronRight,
  ArrowLeft,
  Settings2,
  Clock,
  Filter as FilterIcon,
  ShieldCheck,
  Zap,
  Network,
  Check,
  X,
  Download,
} from 'lucide-react';
import { DataTable, DataTableColumn } from '@/components/ui/data-table';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { SearchBar } from '@/components/ui/search-bar';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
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
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  networkApi,
  WifiNetwork,
  WifiNetworkCreate,
  WifiNetworkUpdate,
} from '@/lib/api';
import { cn } from '@/lib/utils';
import { PageHeader, PageToolbar } from '@/components/layout';
import { useMayWrite, useMayWriteAt, useSiteAllows, ViewOnlyNote } from '@/components/auth/writeAccess';
import { RightsNote } from './RightsNote';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { StatsGrid } from '@/components/ui/stats-grid';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { getApiErrorMessage, isOutcomeUnknown } from '@/lib/api/errors';
import { readControllerDelete, readControllerWrite } from '@/lib/api/controllerSync';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useRecordOnly } from '@/hooks/useRecordOnly';
import { localDate } from '@/lib/localInput';
import { wholeList } from '@/lib/api/readAllPages';
import { SiteField } from './SiteField';
import { SiteLine, useSiteOfRow } from './siteOfRow';

// ─── Helpers ────────────────────────────────────────────────────────

// `labelKey` is a suffix under WifiNetworksPage.security.modes.* (translated at
// the use site). `short` values are technical acronyms, kept verbatim. `color`
// is a className.
const SECURITY_CONFIG: Record<
  string,
  { labelKey: string; short: string; color: string }
> = {
  open: {
    labelKey: 'open',
    short: 'Open',
    color: 'bg-destructive/10 text-destructive border-destructive/20',
  },
  wpa2_personal: {
    labelKey: 'wpa2Personal',
    short: 'WPA2',
    color: 'bg-info/10 text-info border-info/20',
  },
  wpa3_personal: {
    labelKey: 'wpa3Personal',
    short: 'WPA3',
    color: 'bg-success/10 text-success border-success/20',
  },
  wpa2_enterprise: {
    labelKey: 'wpa2Enterprise',
    short: 'WPA2-E',
    color: 'bg-primary/10 text-primary border-primary/20',
  },
  wpa3_enterprise: {
    labelKey: 'wpa3Enterprise',
    short: 'WPA3-E',
    color: 'bg-primary/10 text-primary border-primary/20',
  },
  wpa_wpa2_personal: {
    labelKey: 'wpaWpa2Mixed',
    short: 'WPA/WPA2',
    color: 'bg-warning/10 text-warning border-warning/20',
  },
  wpa2_wpa3_personal: {
    labelKey: 'wpa2Wpa3Mixed',
    short: 'WPA2/WPA3',
    color: 'bg-info/10 text-info border-info/20',
  },
};

// FreeSDN cannot write a PPSK network (the SSID write has no PPSK mode), and the form has no PPSK option, so a save
// would be refused or change the security. Edit stays off for one; it is changed on the controller.
export function isEditableSecurity(sec: string | null | undefined): boolean {
  return sec !== 'ppsk';
}

// Security the backend cannot send to a controller: it refuses every edit of such an SSID there, whatever changed
// (422, _OMADA_UNSENDABLE_SECURITY). An SSID that is only in FreeSDN keeps Edit.
const CONTROLLER_ONLY_SECURITY = ['wpa3_personal', 'wpa2_enterprise', 'wpa3_enterprise'];

/** The key of the reason Edit is off for this network, or null when it can be edited. */
function editOffReason(n: Pick<WifiNetwork, 'security' | 'controller_id'>): string | null {
  if (!isEditableSecurity(n.security)) return 'WifiNetworksPage.ppskEditOnController';
  if (n.controller_id && CONTROLLER_ONLY_SECURITY.includes(n.security)) return 'WifiNetworksPage.securityEditOnController';
  return null;
}

/** Security modes that use a password. */
const usesPassword = (sec: string | undefined) => sec !== 'open' && !sec?.includes('enterprise');

function getSecurityInfo(sec: string, t: TFunction) {
  const cfg = SECURITY_CONFIG[sec];
  if (cfg) {
    return {
      label: t(`WifiNetworksPage.security.modes.${cfg.labelKey}`),
      short: cfg.short,
      color: cfg.color,
    };
  }
  return {
    label: sec.replace(/_/g, ' ').toUpperCase(),
    short: sec.replace(/_/g, ' ').toUpperCase(),
    color: 'bg-muted text-muted-foreground border-muted',
  };
}

const KNOWN_BANDS = ['2.4ghz', '5ghz', '6ghz', 'both', 'all'];

function bandLabel(band: string, t: TFunction) {
  switch (band) {
    case '2.4ghz':
      return '2.4 GHz';
    case '5ghz':
      return '5 GHz';
    case '6ghz':
      return '6 GHz';
    case 'all':
      return '2.4 / 5 / 6 GHz';
    case 'both':
      return '2.4 / 5 GHz';
    // A band FreeSDN has no name for used to read "2.4 / 5 GHz".
    default:
      return t('WifiNetworksPage.detail.bandUnknown');
  }
}

/** The VLAN of a network as text: one number, or the controller's own text for several. Undefined: none. */
const vlanText = (n: Pick<WifiNetwork, 'vlan_id' | 'vlan_in_force'>) => (n.vlan_id ? String(n.vlan_id) : n.vlan_in_force || undefined);

/**
 * Said beside a VLAN that the controller refused or was never given: the record has the new number, `vlan_in_force` the
 * VLANs still in use (empty when FreeSDN knows of none). Undefined: the VLAN shown is in force.
 */
const notTaken = (n: Pick<WifiNetwork, 'vlan_id' | 'vlan_in_force'>, t: TFunction) => {
  if (!n.vlan_id || n.vlan_in_force == null) return undefined;
  return n.vlan_in_force ? t('WifiNetworksPage.detail.vlanNotTaken', { vlans: n.vlan_in_force }) : t('WifiNetworksPage.detail.vlanNotTakenUnknown');
};

/** Whether a network sends on the band of the filter. "5 GHz" used to leave out every network on 2.4 and 5 GHz. */
function sendsOn(band: string, filter: string) {
  const bands = band === 'all' ? ['2.4ghz', '5ghz', '6ghz'] : band === 'both' ? ['2.4ghz', '5ghz'] : [band];
  return filter === 'both' ? bands.length > 1 : bands.includes(filter);
}

// Rate limits are stored/transported in kbps (backend model + Omada sync),
// but the UI presents them to operators in Mbps. Convert at the boundary.
function kbpsToMbps(kbps: number | null | undefined): number | '' {
  if (kbps === null || kbps === undefined) return '';
  return kbps / 1000;
}

function mbpsToKbps(mbps: string): number | undefined {
  if (!mbps) return undefined;
  const parsed = parseFloat(mbps);
  if (Number.isNaN(parsed)) return undefined;
  return Math.round(parsed * 1000);
}

// ─── Badge / Pill Components ────────────────────────────────────────

function WifiStatusBadge({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation('network');
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-medium',
        enabled
          ? 'bg-success/10 text-success border-success/20'
          : 'bg-muted text-muted-foreground border-muted',
      )}
    >
      {enabled ? (
        <>
          <Wifi className="h-3 w-3" /> {t('WifiNetworksPage.status.active')}
        </>
      ) : (
        <>
          <WifiOff className="h-3 w-3" /> {t('WifiNetworksPage.status.disabled')}
        </>
      )}
    </span>
  );
}

function SecurityBadge({ security }: { security: string }) {
  const { t } = useTranslation('network');
  const info = getSecurityInfo(security, t);
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium',
        info.color,
      )}
    >
      <Lock className="h-3 w-3" />
      {security === 'open' ? t('WifiNetworksPage.security.openShort') : info.short}
    </span>
  );
}

function BandBadge({ band }: { band: string }) {
  const { t } = useTranslation('network');
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">
      <Signal className="h-3 w-3" />
      {bandLabel(band, t)}
    </span>
  );
}

function FeaturePill({
  icon: Icon,
  label,
  variant = 'default',
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  variant?: 'default' | 'warn' | 'info' | 'success';
}) {
  const colors = {
    default: 'bg-muted text-muted-foreground',
    warn: 'bg-warning/10 text-warning',
    info: 'bg-info/10 text-info',
    success: 'bg-success/10 text-success',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium',
        colors[variant],
      )}
    >
      <Icon className="h-3 w-3" />
      {label}
    </span>
  );
}

// (Stats migrated inline to canonical <StatsGrid /> in page body)

// ─── WiFi Form Dialog ───────────────────────────────────────────────

interface WifiFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  network?: WifiNetwork;
  onSubmit: (data: WifiNetworkCreate | WifiNetworkUpdate) => void;
  isLoading?: boolean;
}

function WifiFormDialog({
  open,
  onOpenChange,
  network,
  onSubmit,
  isLoading,
}: WifiFormDialogProps) {
  const { t } = useTranslation('network');
  const isEditing = !!network;
  // An SSID on a controller: the backend refuses a change to these before saving (422); shown read-only instead.
  const controllerFieldsLocked = isEditing && !!network?.controller_id;
  const [showPassword, setShowPassword] = useState(false);
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const asksSite = !isEditing && !selectedSiteId;
  const [tab, setTab] = useState('basic');
  // A field on a closed tab is not in the page, so the browser does not check it: checked here on save.
  const [problem, setProblem] = useState<'ssid' | 'vlan' | 'password' | null>(null);
  // Several VLANs have no number to clear: taking them off is a choice of its own.
  const severalVlans = network && !network.vlan_id ? network.vlan_in_force || undefined : undefined;
  const [dropVlans, setDropVlans] = useState(false);

  const defaultData: WifiNetworkCreate = {
    ssid: network?.ssid || '',
    password: '',
    security: network?.security || 'wpa2_personal',
    vlan_id: network?.vlan_id,
    hidden: network?.hidden || false,
    enabled: network?.enabled ?? true,
    band: network?.band || 'both',
    client_isolation: network?.client_isolation || false,
    band_steering: network?.band_steering ?? false,
    fast_roaming: network?.fast_roaming ?? false,
    rate_limit_enabled: network?.rate_limit_enabled || false,
    rate_limit_up: network?.rate_limit_up,
    rate_limit_down: network?.rate_limit_down,
  };

  const [formData, setFormData] = useState<WifiNetworkCreate>(defaultData);

  const findProblem = (): typeof problem => {
    const { ssid, vlan_id: vlan, security, password } = formData;
    if (!ssid) return 'ssid';
    if (vlan && (vlan < 1 || vlan > 4094)) return 'vlan';
    if (!usesPassword(security)) return null;
    const needsPassword = !isEditing || !usesPassword(network?.security);
    if (!password) return needsPassword ? 'password' : null;
    return password.length < 8 || password.length > 63 ? 'password' : null;
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const found = findProblem();
    setProblem(found);
    if (found) {
      setTab(found === 'password' ? 'security' : 'basic');
      return;
    }
    // An empty password is left out, and so is one typed before a mode without a password was chosen: its field is gone.
    const sendsPassword = !!formData.password && usesPassword(formData.security);
    if (!isEditing) {
      const newNetwork = { ...formData };
      if (!sendsPassword) delete newNetwork.password;
      onSubmit(newNetwork);
      return;
    }
    // Only what was changed is sent, for the server asks the controller for each field that is named: FreeSDN's record
    // can be older than the controller, and a rename would bring back the old band. An emptied VLAN or rate limit is
    // sent as null. A save without a change is sent too: the server repeats what the controller has not taken yet.
    const submitData: WifiNetworkUpdate = Object.fromEntries(
      Object.entries(formData)
        .map(([field, value]) => [field, value ?? null] as const)
        .filter(([field, value]) => value !== (defaultData[field as keyof WifiNetworkCreate] ?? null)),
    );
    if (!sendsPassword) delete submitData.password;
    if (severalVlans && dropVlans) submitData.vlan_id = null;
    onSubmit(submitData);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[640px] max-h-[90vh] overflow-hidden flex flex-col">
        <DialogHeader>
          <DialogTitle>
            {isEditing
              ? t('WifiNetworksPage.form.editTitle')
              : t('WifiNetworksPage.form.createTitle')}
          </DialogTitle>
          <DialogDescription>
            {isEditing
              ? t('WifiNetworksPage.form.editDescription')
              : t('WifiNetworksPage.form.createDescription')}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="flex flex-col flex-1 overflow-hidden">
          <Tabs value={tab} onValueChange={setTab} className="flex-1 overflow-hidden flex flex-col">
            <TabsList className="w-full justify-start">
              <TabsTrigger value="basic">{t('WifiNetworksPage.form.tabs.basic')}</TabsTrigger>
              <TabsTrigger value="security">{t('WifiNetworksPage.form.tabs.security')}</TabsTrigger>
              <TabsTrigger value="advanced">{t('WifiNetworksPage.form.tabs.advanced')}</TabsTrigger>
              <TabsTrigger value="qos">{t('WifiNetworksPage.form.tabs.qos')}</TabsTrigger>
            </TabsList>

            <div className="flex-1 overflow-y-auto pr-1 mt-4">
              {/* ── Basic ───────────────────────────── */}
              <TabsContent value="basic" className="space-y-4 mt-0">
                {asksSite && (
                  <SiteField
                    value={formData.site_id}
                    onChange={(site_id) => setFormData((prev) => ({ ...prev, site_id }))}
                  />
                )}
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label htmlFor="ssid">{t('WifiNetworksPage.form.fields.ssid')}</Label>
                    <Input
                      id="ssid"
                      value={formData.ssid}
                      onChange={(e) =>
                        setFormData({ ...formData, ssid: e.target.value })
                      }
                      placeholder={t('WifiNetworksPage.form.placeholders.ssid')}
                      maxLength={32}
                      required
                    />
                    {problem === 'ssid' && (
                      <p role="alert" className="text-xs text-destructive">{t('WifiNetworksPage.form.problems.ssid')}</p>
                    )}
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="band">{t('WifiNetworksPage.form.fields.band')}</Label>
                    <Select
                      value={formData.band}
                      onValueChange={(v) =>
                        setFormData({ ...formData, band: v })
                      }
                    >
                      <SelectTrigger id="band" aria-label={t('WifiNetworksPage.form.fields.band')}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="both">{t('WifiNetworksPage.form.bandOptions.both')}</SelectItem>
                        <SelectItem value="2.4ghz">{t('WifiNetworksPage.form.bandOptions.band24')}</SelectItem>
                        <SelectItem value="5ghz">{t('WifiNetworksPage.form.bandOptions.band5')}</SelectItem>
                        {network?.band === '6ghz' && <SelectItem value="6ghz">{t('WifiNetworksPage.form.bandOptions.band6')}</SelectItem>}
                        {network?.band && !KNOWN_BANDS.includes(network.band) && (
                          <SelectItem value={network.band}>{bandLabel(network.band, t)}</SelectItem>
                        )}
                        <SelectItem value="all">{t('WifiNetworksPage.form.bandOptions.all')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label htmlFor="vlan_id">{t('WifiNetworksPage.form.fields.vlanId')}</Label>
                    <IntegerInput
                      id="vlan_id"
                      min={1}
                      max={4094}
                      value={formData.vlan_id || null}
                      onValueChange={(n) => setFormData({ ...formData, vlan_id: n })}
                      onClear={() => setFormData({ ...formData, vlan_id: undefined })}
                      placeholder={dropVlans ? t('WifiNetworksPage.form.placeholders.defaultVlan') : severalVlans ?? t('WifiNetworksPage.form.placeholders.defaultVlan')}
                      disabled={dropVlans}
                      aria-describedby={severalVlans ? 'vlan_id_several' : undefined}
                    />
                    {severalVlans && (
                      <>
                        <p id="vlan_id_several" className="text-xs text-muted-foreground">
                          {t('WifiNetworksPage.form.severalVlans', { vlans: severalVlans })}
                        </p>
                        <div className="flex items-center gap-2">
                          <Checkbox
                            id="vlan_id_none"
                            checked={dropVlans}
                            onCheckedChange={(checked) => {
                              setDropVlans(checked === true);
                              if (checked === true) setFormData((prev) => ({ ...prev, vlan_id: undefined }));
                            }}
                          />
                          <Label htmlFor="vlan_id_none" className="text-xs font-normal">
                            {t('WifiNetworksPage.form.dropVlans')}
                          </Label>
                        </div>
                      </>
                    )}
                    {problem === 'vlan' && (
                      <p role="alert" className="text-xs text-destructive">{t('WifiNetworksPage.form.problems.vlan')}</p>
                    )}
                  </div>
                  <div className="flex items-end pb-1">
                    <div className="flex items-center justify-between rounded-lg border p-3 w-full">
                      <div className="space-y-0.5">
                        <Label className="text-sm">{t('WifiNetworksPage.form.fields.enabled')}</Label>
                      </div>
                      <Switch aria-label={t('WifiNetworksPage.form.fields.enabled')}
                        disabled={controllerFieldsLocked}
                        checked={formData.enabled}
                        onCheckedChange={(c) =>
                          setFormData({ ...formData, enabled: c })
                        }
                      />
                    </div>
                  </div>
                </div>
                {controllerFieldsLocked && (
                  <p role="note" className="text-xs text-muted-foreground">{t('WifiNetworksPage.form.enabledOnController')}</p>
                )}
              </TabsContent>

              {/* ── Security ─────────────────────────── */}
              <TabsContent value="security" className="space-y-4 mt-0">
                <div className="space-y-2">
                  <Label>{t('WifiNetworksPage.form.fields.securityMode')}</Label>
                  <Select
                    value={formData.security}
                    onValueChange={(v) =>
                      setFormData({ ...formData, security: v })
                    }
                  >
                    <SelectTrigger aria-label={t('WifiNetworksPage.form.fields.securityMode')}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="wpa3_personal" disabled={controllerFieldsLocked}>{t('WifiNetworksPage.security.modes.wpa3Personal')}</SelectItem>
                      <SelectItem value="wpa2_wpa3_personal">
                        {t('WifiNetworksPage.security.modes.wpa2Wpa3Transition')}
                      </SelectItem>
                      <SelectItem value="wpa2_personal">{t('WifiNetworksPage.security.modes.wpa2Personal')}</SelectItem>
                      <SelectItem value="wpa3_enterprise" disabled={controllerFieldsLocked}>
                        {t('WifiNetworksPage.security.modes.wpa3Enterprise')}
                      </SelectItem>
                      <SelectItem value="wpa2_enterprise" disabled={controllerFieldsLocked}>
                        {t('WifiNetworksPage.security.modes.wpa2Enterprise')}
                      </SelectItem>
                      <SelectItem value="wpa_wpa2_personal">
                        {t('WifiNetworksPage.security.modes.wpaWpa2MixedLegacy')}
                      </SelectItem>
                      <SelectItem value="open">{t('WifiNetworksPage.security.modes.open')}</SelectItem>
                      {/* One FreeSDN does not offer (WEP): without its own row the field was blank. */}
                      {network?.security && !SECURITY_CONFIG[network.security] && (
                        <SelectItem value={network.security}>{getSecurityInfo(network.security, t).label}</SelectItem>
                      )}
                    </SelectContent>
                  </Select>
                  {controllerFieldsLocked && (
                    <p role="note" className="text-xs text-muted-foreground">{t('WifiNetworksPage.securityEditOnController')}</p>
                  )}
                </div>

                {usesPassword(formData.security) && (
                    <div className="space-y-2">
                      <Label htmlFor="password">{t('WifiNetworksPage.form.fields.preSharedKey')}</Label>
                      <div className="relative">
                        <Input
                          id="password"
                          type={showPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          value={formData.password}
                          onChange={(e) =>
                            setFormData({
                              ...formData,
                              password: e.target.value,
                            })
                          }
                          placeholder={
                            isEditing
                              ? t('WifiNetworksPage.form.placeholders.unchanged')
                              : t('WifiNetworksPage.form.placeholders.minChars')
                          }
                          minLength={isEditing ? 0 : 8}
                          required={!isEditing}
                        />
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="absolute right-1 top-1 h-7 w-7 p-0"
                          aria-label={showPassword ? t('common:hidePassword') : t('common:showPassword')}
                          onClick={() => setShowPassword(!showPassword)}
                        >
                          {showPassword ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </Button>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {t('WifiNetworksPage.form.help.wpaPassword')}
                      </p>
                      {problem === 'password' && (
                        <p role="alert" className="text-xs text-destructive">{t('WifiNetworksPage.form.problems.password')}</p>
                      )}
                    </div>
                  )}

                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div className="space-y-0.5">
                    <Label className="text-sm">{t('WifiNetworksPage.form.fields.hiddenNetwork')}</Label>
                    <p className="text-xs text-muted-foreground">
                      {t('WifiNetworksPage.form.help.hiddenNetwork')}
                    </p>
                  </div>
                  <Switch aria-label={t('WifiNetworksPage.form.fields.hiddenNetwork')}
                    checked={formData.hidden}
                    onCheckedChange={(c) =>
                      setFormData({ ...formData, hidden: c })
                    }
                  />
                </div>
              </TabsContent>

              {/* ── Advanced ─────────────────────────── */}
              <TabsContent value="advanced" className="space-y-4 mt-0">
                {(controllerFieldsLocked || !isEditing) && (
                  <p role="note" className="text-xs text-muted-foreground">
                    {t(controllerFieldsLocked ? 'WifiNetworksPage.form.controllerFieldsReadOnly' : 'WifiNetworksPage.form.controllerFieldsNotSent')}
                  </p>
                )}
                <div className="grid grid-cols-1 gap-3">
                  {[
                    {
                      key: 'client_isolation' as const,
                      label: t('WifiNetworksPage.form.advanced.clientIsolation.label'),
                      desc: t('WifiNetworksPage.form.advanced.clientIsolation.desc'),
                      icon: Users,
                    },
                    {
                      key: 'band_steering' as const,
                      label: t('WifiNetworksPage.form.advanced.bandSteering.label'),
                      desc: t('WifiNetworksPage.form.advanced.bandSteering.desc'),
                      icon: Radio,
                    },
                    {
                      key: 'fast_roaming' as const,
                      label: t('WifiNetworksPage.form.advanced.fastRoaming.label'),
                      desc: t('WifiNetworksPage.form.advanced.fastRoaming.desc'),
                      icon: Zap,
                    },
                  ].map((opt) => (
                    <div
                      key={opt.key}
                      className="flex items-center justify-between rounded-lg border p-3"
                    >
                      <div className="flex items-center gap-3">
                        <opt.icon className="h-4 w-4 text-muted-foreground" />
                        <div className="space-y-0.5">
                          <Label className="text-sm">{opt.label}</Label>
                          <p className="text-xs text-muted-foreground">
                            {opt.desc}
                          </p>
                        </div>
                      </div>
                      <Switch
                        aria-label={opt.label}
                        disabled={controllerFieldsLocked}
                        checked={
                          formData[opt.key] as boolean | undefined
                        }
                        onCheckedChange={(c) =>
                          setFormData({ ...formData, [opt.key]: c })
                        }
                      />
                    </div>
                  ))}
                </div>
              </TabsContent>

              {/* ── QoS / Rate Limiting ──────────────── */}
              <TabsContent value="qos" className="space-y-4 mt-0">
                {(controllerFieldsLocked || !isEditing) && (
                  <p role="note" className="text-xs text-muted-foreground">
                    {t(controllerFieldsLocked ? 'WifiNetworksPage.form.controllerFieldsReadOnly' : 'WifiNetworksPage.form.controllerFieldsNotSent')}
                  </p>
                )}
                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div className="space-y-0.5">
                    <Label className="text-sm">{t('WifiNetworksPage.form.qos.enableRateLimiting')}</Label>
                    <p className="text-xs text-muted-foreground">
                      {t('WifiNetworksPage.form.qos.capBandwidth')}
                    </p>
                  </div>
                  <Switch aria-label={t('WifiNetworksPage.form.qos.enableRateLimiting')}
                    disabled={controllerFieldsLocked}
                    checked={formData.rate_limit_enabled}
                    onCheckedChange={(c) =>
                      setFormData({ ...formData, rate_limit_enabled: c })
                    }
                  />
                </div>

                {formData.rate_limit_enabled && (
                  <div className="grid grid-cols-2 gap-4">
                    {/* Storage/wire unit is kbps (matches backend model +
                        Omada sync). Show the operator Mbps and convert on the
                        boundary: kbps→Mbps on display, Mbps→kbps on change. */}
                    <div className="space-y-2">
                      <Label>{t('WifiNetworksPage.form.qos.downloadLimit')}</Label>
                      <Input aria-label={t('WifiNetworksPage.form.qos.downloadLimit')}
                        disabled={controllerFieldsLocked}
                        type="number"
                        min={1}
                        value={kbpsToMbps(formData.rate_limit_down)}
                        onChange={(e) =>
                          setFormData({
                            ...formData,
                            rate_limit_down: mbpsToKbps(e.target.value),
                          })
                        }
                        placeholder={t('WifiNetworksPage.form.placeholders.unlimited')}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>{t('WifiNetworksPage.form.qos.uploadLimit')}</Label>
                      <Input aria-label={t('WifiNetworksPage.form.qos.uploadLimit')}
                        disabled={controllerFieldsLocked}
                        type="number"
                        min={1}
                        value={kbpsToMbps(formData.rate_limit_up)}
                        onChange={(e) =>
                          setFormData({
                            ...formData,
                            rate_limit_up: mbpsToKbps(e.target.value),
                          })
                        }
                        placeholder={t('WifiNetworksPage.form.placeholders.unlimited')}
                      />
                    </div>
                  </div>
                )}
              </TabsContent>
            </div>
          </Tabs>

          <DialogFooter className="mt-4 pt-4 border-t">
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              {t('WifiNetworksPage.actions.cancel')}
            </Button>
            <Button type="submit" disabled={isLoading || (asksSite && !formData.site_id)}>
              {isLoading ? (
                <>
                  <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                  {isEditing
                    ? t('WifiNetworksPage.actions.saving')
                    : t('WifiNetworksPage.actions.creating')}
                </>
              ) : isEditing ? (
                t('WifiNetworksPage.actions.saveChanges')
              ) : (
                t('WifiNetworksPage.actions.createNetwork')
              )}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ─── Detail / Edit Panel ────────────────────────────────────────────

function WifiDetailPanel({
  network,
  mayWrite,
  onClose,
  onEdit,
  onToggle,
}: {
  network: WifiNetwork;
  mayWrite: boolean;
  onClose: () => void;
  onEdit: () => void;
  onToggle: () => void;
}) {
  const { t } = useTranslation('network');
  const secInfo = getSecurityInfo(network.security, t);
  const editOff = editOffReason(network);

  const features: { label: string; value: boolean; icon: React.ComponentType<{ className?: string }> }[] = [
    { label: t('WifiNetworksPage.features.clientIsolation'), value: network.client_isolation, icon: Users },
    { label: t('WifiNetworksPage.features.bandSteering'), value: network.band_steering, icon: Radio },
    { label: t('WifiNetworksPage.features.fastRoaming'), value: network.fast_roaming, icon: Zap },
    { label: t('WifiNetworksPage.features.hiddenSsid'), value: network.hidden, icon: EyeOff },
    { label: t('WifiNetworksPage.features.guestNetwork'), value: network.guest_network, icon: Globe },
    { label: t('WifiNetworksPage.features.rateLimiting'), value: network.rate_limit_enabled, icon: Shield },
    { label: t('WifiNetworksPage.features.macFiltering'), value: network.mac_filter_enabled, icon: FilterIcon },
    { label: t('WifiNetworksPage.features.captivePortal'), value: network.portal_enabled, icon: Globe },
    { label: t('WifiNetworksPage.features.schedule'), value: network.schedule_enabled, icon: Clock },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <Button aria-label={t('common:back')} variant="ghost" size="icon" className="shrink-0" onClick={onClose}>
            <ArrowLeft className="h-5 w-5" />
          </Button>
          <div
            className={cn(
              'flex h-12 w-12 shrink-0 items-center justify-center rounded-xl',
              network.enabled ? 'bg-success/10' : 'bg-muted',
            )}
          >
            {network.enabled ? (
              <Wifi className="h-6 w-6 text-success" />
            ) : (
              <WifiOff className="h-6 w-6 text-muted-foreground" />
            )}
          </div>
          <div className="min-w-0">
            <h1 className="text-xl font-semibold flex flex-wrap items-center gap-2">
              {network.ssid}
              <WifiStatusBadge enabled={network.enabled} />
            </h1>
            <p className="text-sm text-muted-foreground">
              {network.wlan_group_name
                ? t('WifiNetworksPage.detail.wlanGroup', { name: network.wlan_group_name })
                : t('WifiNetworksPage.detail.wifiNetwork')}
              {network.external_id && (
                <span className="ml-2 text-xs text-muted-foreground">
                  {t('WifiNetworksPage.detail.idLabel', { id: network.external_id })}
                </span>
              )}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" disabled={!mayWrite} onClick={onToggle}>
            {network.enabled ? (
              <>
                <PowerOff className="mr-2 h-4 w-4" /> {t('WifiNetworksPage.actions.disable')}
              </>
            ) : (
              <>
                <Power className="mr-2 h-4 w-4" /> {t('WifiNetworksPage.actions.enable')}
              </>
            )}
          </Button>
          <Button
            size="sm"
            onClick={onEdit}
            disabled={!mayWrite || !!editOff}
            title={editOff ? t(editOff) : undefined}
          >
            <Pencil className="mr-2 h-4 w-4" /> {t('WifiNetworksPage.actions.edit')}
          </Button>
        </div>
      </div>
      {/* Why Edit is off, where everyone sees it: a disabled button shows no hover text (review 2026-12-19). */}
      {editOff && <p className="text-sm text-muted-foreground">{t(editOff)}</p>}
      <ViewOnlyNote show={!mayWrite} />

      {/* Summary Cards */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              {t('WifiNetworksPage.detail.cards.security')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-muted-foreground" />
              <span className="font-semibold text-sm">{secInfo.label}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              {t('WifiNetworksPage.detail.cards.band')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <Signal className="h-4 w-4 text-muted-foreground" />
              <span className="font-semibold text-sm">
                {bandLabel(network.band, t)}
              </span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              {t('WifiNetworksPage.detail.cards.vlan')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-muted-foreground" />
              <span className="font-semibold text-sm">
                {vlanText(network)
                  ? t('WifiNetworksPage.detail.vlanValue', { id: vlanText(network) })
                  : t('WifiNetworksPage.detail.defaultVlan')}
              </span>
            </div>
            {notTaken(network, t) && <p className="mt-1 text-xs text-warning">{notTaken(network, t)}</p>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              {t('WifiNetworksPage.detail.cards.type')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              {network.guest_network ? (
                <Globe className="h-4 w-4 text-info" />
              ) : (
                <Lock className="h-4 w-4 text-muted-foreground" />
              )}
              <span className="font-semibold text-sm">
                {network.guest_network
                  ? t('WifiNetworksPage.detail.typeGuest')
                  : t('WifiNetworksPage.detail.typePrivate')}
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Features Grid */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('WifiNetworksPage.detail.featuresTitle')}</CardTitle>
          <CardDescription>
            {t('WifiNetworksPage.detail.featuresDescription')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {features.map((f) => (
              <div
                key={f.label}
                className="flex items-center justify-between rounded-lg border px-3 py-2.5"
              >
                <div className="flex items-center gap-2 text-sm">
                  <f.icon className="h-4 w-4 text-muted-foreground" />
                  {f.label}
                </div>
                {f.value ? (
                  <Badge
                    variant="secondary"
                    className="bg-success/10 text-success border-success/20"
                  >
                    <Check className="h-3 w-3 mr-1" /> {t('WifiNetworksPage.toggle.on')}
                  </Badge>
                ) : (
                  <Badge
                    variant="secondary"
                    className="bg-muted text-muted-foreground border-muted"
                  >
                    <X className="h-3 w-3 mr-1" /> {t('WifiNetworksPage.toggle.off')}
                  </Badge>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Rate Limit detail */}
      {network.rate_limit_enabled && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('WifiNetworksPage.detail.rateLimitingTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-4">
              <div className="rounded-lg border p-3 text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('WifiNetworksPage.detail.download')}</p>
                <p className="text-lg font-bold">
                  {network.rate_limit_down
                    ? t('WifiNetworksPage.detail.mbps', { value: kbpsToMbps(network.rate_limit_down) })
                    : t('WifiNetworksPage.detail.unlimited')}
                </p>
              </div>
              <div className="rounded-lg border p-3 text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('WifiNetworksPage.detail.upload')}</p>
                <p className="text-lg font-bold">
                  {network.rate_limit_up
                    ? t('WifiNetworksPage.detail.mbps', { value: kbpsToMbps(network.rate_limit_up) })
                    : t('WifiNetworksPage.detail.unlimited')}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════
// Main Page Component
// ═══════════════════════════════════════════════════════════════════

export default function WifiNetworksPage() {
  const { t } = useTranslation('network');
  const confirm = useConfirm();
  const recordOnly = useRecordOnly();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  // The server's own rule for every change here (network.py).
  const siteAllows = useSiteAllows('write');
  const mayWrite = useMayWrite('config:write') && siteAllows;
  // With all sites on screen the rows are of different sites, and the server asks for the row's own.
  const mayWriteAt = useMayWriteAt();
  const mayWriteRow = (network: WifiNetwork) => mayWrite && mayWriteAt('config:write', network.site_id);
  const siteOf = useSiteOfRow();

  // ── State ──────────────────────────────────────
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [bandFilter, setBandFilter] = useRememberedState<string>('bandFilter', 'all');
  const [searchParams, setSearchParams] = useSearchParams();
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editingNetwork, setEditingNetwork] = useState<WifiNetwork | undefined>();
  const [deletingNetwork, setDeletingNetwork] = useState<WifiNetwork | undefined>();
  const [selectedRows, setSelectedRows] = useState<WifiNetwork[]>([]);
  const [selectedNetworkId, setSelectedNetworkId] = useState<string | undefined>(
    searchParams.get('network') || undefined,
  );

  // URL ↔ state sync: ?network=<id>
  const selectNetwork = useCallback(
    (network: WifiNetwork | null | undefined) => {
      if (network) {
        setSelectedNetworkId(network.id);
        setSearchParams(
          (prev) => {
            prev.set('network', network.id);
            return prev;
          },
          { replace: true },
        );
      } else {
        setSelectedNetworkId(undefined);
        setSearchParams(
          (prev) => {
            prev.delete('network');
            return prev;
          },
          { replace: true },
        );
      }
    },
    [setSearchParams],
  );

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ── Queries / Mutations ────────────────────────
  const { data, isLoading, isLoadingError, isRefetchError, dataUpdatedAt, error: failure, refetch } = useQuery({
    queryKey: ['wifi-networks', { siteId: selectedSiteId }],
    queryFn: () => wholeList(500, (skip) => networkApi.wifi.list({ site_id: selectedSiteId ?? undefined, skip, limit: 500 })),
  });

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const onMutationError = (err: any) =>
    toast({
      title: t('common:error'),
      description: getApiErrorMessage(err, t('errors:internalServer')),
      variant: 'destructive',
    });

  // A create, edit or toggle is kept in FreeSDN even when the controller did not confirm it
  // (controller_synced: false). Say so, with the controller's reason.
  const warnUnconfirmed = (res: { data?: WifiNetwork }) => {
    const warning = readControllerWrite(res);
    if (warning === null) return;
    toast({
      title: t('WifiNetworksPage.toast.savedUnconfirmedTitle'),
      description: t('WifiNetworksPage.toast.savedUnconfirmed', {
        name: res.data?.ssid ?? '',
        warning: warning || t('WifiNetworksPage.toast.noReason'),
      }),
      variant: 'destructive',
    });
  };

  // 502 outcome_unknown: the controller's answer was lost, but FreeSDN saved its record. Shown as saved with a
  // warning, the list read again and the dialog closed, so a second submit does not make the SSID twice.
  const savedButUnknown = (err: unknown, ssid: string | undefined) => {
    queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
    toast({
      title: t('WifiNetworksPage.toast.savedUnconfirmedTitle'),
      description: t('WifiNetworksPage.toast.savedOutcomeUnknown', {
        name: ssid ?? '',
        warning: getApiErrorMessage(err, t('WifiNetworksPage.toast.noReason')),
      }),
      variant: 'destructive',
    });
  };

  const createMutation = useMutation({
    mutationFn: (d: WifiNetworkCreate) =>
      networkApi.wifi.create({ ...d, site_id: d.site_id ?? selectedSiteId ?? undefined }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
      setCreateDialogOpen(false);
      warnUnconfirmed(res);
    },
    onError: (err: unknown, d) => {
      if (!isOutcomeUnknown(err)) return onMutationError(err);
      setCreateDialogOpen(false);
      savedButUnknown(err, d.ssid);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data: d }: { id: string; data: WifiNetworkUpdate }) =>
      networkApi.wifi.update(id, d),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
      setEditingNetwork(undefined);
      warnUnconfirmed(res);
    },
    onError: (err: unknown, { data: d }) => {
      if (!isOutcomeUnknown(err)) return onMutationError(err);
      const ssid = d.ssid ?? editingNetwork?.ssid;
      setEditingNetwork(undefined);
      savedButUnknown(err, ssid);
    },
  });

  const deleteMutation = useMutation({
    // One of several (inBulk) only says that it was kept; a single one offers to remove the record alone.
    mutationFn: async ({ network, inBulk }: { network: WifiNetwork; inBulk?: boolean }) => {
      const res = await networkApi.wifi.delete(network.id);
      const outcome = readControllerDelete(res);
      if (inBulk || outcome.kind !== 'kept') return res;
      const warning = outcome.warning ?? t('WifiNetworksPage.toast.noReason');
      const removed = await recordOnly(t('WifiNetworksPage.toast.deleteKept', { name: network.ssid, warning }), () =>
        networkApi.wifi.delete(network.id, { localOnly: true }));
      if (removed && selectedNetworkId === network.id) selectNetwork(undefined);
      return undefined;
    },
    onSuccess: (res, { network }) => {
      queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
      setDeletingNetwork(undefined);
      if (!res) return;
      // The delete went to the controller first. When it did not confirm,
      // say so: either FreeSDN removed its record anyway (the SSID may still
      // be broadcasting) or it kept the record.
      const outcome = readControllerDelete(res);
      if (outcome.kind !== 'kept' && selectedNetworkId === network.id) {
        selectNetwork(undefined);
      }
      if (outcome.kind === 'deleted') return;
      const warning = outcome.warning ?? t('WifiNetworksPage.toast.noReason');
      toast({
        title: t('WifiNetworksPage.toast.controllerUnconfirmed'),
        description: outcome.kind === 'kept'
          ? t('WifiNetworksPage.toast.deleteKept', { name: network.ssid, warning })
          : t('WifiNetworksPage.toast.deleteUnconfirmed', { name: network.ssid, warning }),
        variant: 'destructive',
      });
    },
    onError: onMutationError,
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      networkApi.wifi.toggle(id, enabled),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
      warnUnconfirmed(res);
    },
    // 502 outcome_unknown: the controller may have switched the SSID, and FreeSDN left its record as it was. Not a
    // failed toggle: the list is read again and the message says to check before switching it again (row F13).
    onError: (err: unknown, { id, enabled }) => {
      if (!isOutcomeUnknown(err)) return onMutationError(err);
      queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
      const items: WifiNetwork[] = data?.data?.items ?? [];
      const name = items.find((n) => n.id === id)?.ssid ?? '';
      toast({
        title: t('WifiNetworksPage.toast.toggleOutcomeUnknownTitle'),
        description: t(enabled ? 'WifiNetworksPage.toast.toggleOnOutcomeUnknown' : 'WifiNetworksPage.toast.toggleOffOutcomeUnknown', {
          name,
          warning: getApiErrorMessage(err, t('WifiNetworksPage.toast.noReason')),
        }),
        variant: 'destructive',
      });
    },
  });

  // ── Dedup: group by external_id ────────────────
  // Multiple controllers may sync the same SSID. Show unique SSIDs.
  const uniqueNetworks = useMemo(() => {
    const networks: WifiNetwork[] = data?.data?.items ?? [];
    const map = new Map<string, WifiNetwork>();
    for (const n of networks) {
      const key = n.external_id || n.id;
      if (!map.has(key)) map.set(key, n);
    }
    return Array.from(map.values());
  }, [data?.data?.items]);

  // Derive selected network from data (auto-refreshes after mutations)
  const selectedNetwork = useMemo(
    () =>
      selectedNetworkId
        ? uniqueNetworks.find((n) => n.id === selectedNetworkId)
        : undefined,
    [uniqueNetworks, selectedNetworkId],
  );

  // Resolve ?network=<id> from URL when data first loads
  const networkIdFromUrl = searchParams.get('network');
  useEffect(() => {
    if (!uniqueNetworks.length || !networkIdFromUrl) return;
    if (selectedNetworkId === networkIdFromUrl) return;
    const match = uniqueNetworks.find((n) => n.id === networkIdFromUrl);
    if (match) {
      setSelectedNetworkId(networkIdFromUrl);
    }
  }, [uniqueNetworks, networkIdFromUrl, selectedNetworkId]);

  // ── Filtering ──────────────────────────────────
  const filteredNetworks = useMemo(() => {
    return uniqueNetworks.filter((n) => {
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        if (
          !n.ssid.toLowerCase().includes(q) &&
          !vlanText(n)?.includes(q) &&
          !(n.security && n.security.toLowerCase().includes(q))
        )
          return false;
      }
      if (statusFilter === 'active' && !n.enabled) return false;
      if (statusFilter === 'disabled' && n.enabled) return false;
      if (statusFilter === 'guest' && !n.guest_network) return false;
      if (bandFilter !== 'all' && !sendsOn(n.band, bandFilter)) return false;
      return true;
    });
  }, [uniqueNetworks, searchQuery, statusFilter, bandFilter]);

  // ── Table Columns ──────────────────────────────
  const columns: DataTableColumn<WifiNetwork>[] = [
    {
      id: 'ssid',
      header: t('WifiNetworksPage.columns.network'),
      cell: (n: WifiNetwork) => (
        <button
          className="flex items-center gap-3 text-left group w-full"
          onClick={() => selectNetwork(n)}
        >
          <div
            className={cn(
              'flex h-9 w-9 items-center justify-center rounded-lg shrink-0',
              n.enabled ? 'bg-success/10' : 'bg-muted',
            )}
          >
            {n.enabled ? (
              <Wifi className="h-5 w-5 text-success" />
            ) : (
              <WifiOff className="h-5 w-5 text-muted-foreground" />
            )}
          </div>
          <div className="min-w-0">
            <div className="font-medium flex items-center gap-2 group-hover:text-primary transition-colors">
              {n.ssid}
              {n.hidden && (
                <TooltipProvider>
                  <Tooltip>
                    {/* asChild: the default trigger is a <button>, and this
                        sits inside the row's name button. A button inside a
                        button is invalid HTML (React logged it on every load)
                        and breaks the row for keyboard and screen readers. */}
                    <TooltipTrigger asChild>
                      <span role="img" aria-label={t('WifiNetworksPage.features.hiddenSsid')}>
                        <EyeOff className="h-3.5 w-3.5 text-muted-foreground" />
                      </span>
                    </TooltipTrigger>
                    <TooltipContent>{t('WifiNetworksPage.features.hiddenSsid')}</TooltipContent>
                  </Tooltip>
                </TooltipProvider>
              )}
              {n.guest_network && (
                <Badge
                  variant="outline"
                  className="whitespace-nowrap text-[10px] px-1.5 py-0 h-4 bg-info/10 text-info border-info/20"
                >
                  {t('WifiNetworksPage.detail.typeGuest')}
                </Badge>
              )}
            </div>
            <div className="text-xs text-muted-foreground flex flex-wrap items-center gap-x-2">
              {vlanText(n) ? (
                <span className="whitespace-nowrap">{t('WifiNetworksPage.detail.vlanValue', { id: vlanText(n) })}</span>
              ) : (
                <span className="whitespace-nowrap">{t('WifiNetworksPage.form.placeholders.defaultVlan')}</span>
              )}
              {notTaken(n, t) && <span className="text-warning">{notTaken(n, t)}</span>}
              {n.wlan_group_name && (
                <>
                  <span className="text-muted-foreground/40 max-sm:hidden" aria-hidden="true">·</span>
                  <span className="whitespace-nowrap">{n.wlan_group_name}</span>
                </>
              )}
            </div>
          </div>
          <ChevronRight className="h-4 w-4 text-muted-foreground ml-auto opacity-0 group-hover:opacity-100 transition-opacity shrink-0" />
        </button>
      ),
    },
    ...(uniqueNetworks.some(siteOf) ? [{
      id: 'site',
      header: t('SiteField.label'),
      cell: (n: WifiNetwork) => <span className="whitespace-nowrap text-sm">{siteOf(n) ?? '-'}</span>,
    }] : []),
    {
      id: 'status',
      header: t('WifiNetworksPage.columns.status'),
      cell: (n: WifiNetwork) => <WifiStatusBadge enabled={n.enabled} />,
    },
    {
      id: 'security',
      header: t('WifiNetworksPage.columns.security'),
      cell: (n: WifiNetwork) => <SecurityBadge security={n.security} />,
    },
    {
      id: 'band',
      header: t('WifiNetworksPage.columns.band'),
      cell: (n: WifiNetwork) => <BandBadge band={n.band} />,
    },
    {
      id: 'features',
      header: t('WifiNetworksPage.columns.features'),
      cell: (n: WifiNetwork) => (
        <div className="flex flex-wrap gap-1">
          {n.client_isolation && (
            <FeaturePill icon={Users} label={t('WifiNetworksPage.pills.isolated')} variant="warn" />
          )}
          {n.fast_roaming && (
            <FeaturePill icon={Zap} label="802.11r" variant="info" />
          )}
          {n.band_steering && (
            <FeaturePill icon={Radio} label={t('WifiNetworksPage.pills.steering')} variant="info" />
          )}
          {n.rate_limit_enabled && (
            <FeaturePill
              icon={Shield}
              label={
                n.rate_limit_down || n.rate_limit_up
                  ? `${n.rate_limit_down ? kbpsToMbps(n.rate_limit_down) : '∞'}/${n.rate_limit_up ? kbpsToMbps(n.rate_limit_up) : '∞'}`
                  : t('WifiNetworksPage.pills.limited')
              }
              variant="default"
            />
          )}
          {n.guest_network && (
            <FeaturePill icon={Globe} label={t('WifiNetworksPage.detail.typeGuest')} variant="success" />
          )}
        </div>
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (n: WifiNetwork) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="sm" aria-label={t('WifiNetworksPage.actions.menuFor', { ssid: n.ssid })}>
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={() => selectNetwork(n)}>
              <Settings2 className="mr-2 h-4 w-4" />
              {t('WifiNetworksPage.actions.viewDetails')}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem disabled={!mayWriteRow(n) || toggleMutation.isPending}
              onClick={() =>
                toggleMutation.mutate({
                  id: n.id,
                  enabled: !n.enabled,
                })
              }
            >
              {n.enabled ? (
                <>
                  <PowerOff className="mr-2 h-4 w-4" /> {t('WifiNetworksPage.actions.disable')}
                </>
              ) : (
                <>
                  <Power className="mr-2 h-4 w-4" /> {t('WifiNetworksPage.actions.enable')}
                </>
              )}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onClick={() => !editOffReason(n) && setEditingNetwork(n)}
              disabled={!mayWriteRow(n) || !!editOffReason(n)}
            >
              <Pencil className="mr-2 h-4 w-4" />
              {!editOffReason(n) ? (
                t('WifiNetworksPage.actions.edit')
              ) : (
                // A disabled menu item shows no hover text: the reason is part of the item.
                <span className="flex flex-col">
                  {t('WifiNetworksPage.actions.edit')}
                  <span className="text-xs text-muted-foreground">{t('WifiNetworksPage.ppskEditShort')}</span>
                </span>
              )}
            </DropdownMenuItem>
            <DropdownMenuItem
              disabled={!mayWriteRow(n)}
              onClick={() => setDeletingNetwork(n)}
              className="text-destructive focus:text-destructive"
            >
              <Trash2 className="mr-2 h-4 w-4" /> {t('WifiNetworksPage.actions.delete')}
            </DropdownMenuItem>
            <RightsNote inMenu show={mayWrite && !mayWriteRow(n)} />
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  const stats = useMemo(() => {
    const active = uniqueNetworks.filter((n) => n.enabled).length;
    const guest = uniqueNetworks.filter((n) => n.guest_network).length;
    const hidden = uniqueNetworks.filter((n) => n.hidden).length;
    return { total: uniqueNetworks.length, active, guest, hidden };
  }, [uniqueNetworks]);

  const hasActiveFilters =
    searchQuery !== '' || statusFilter !== 'all' || bandFilter !== 'all';

  // ── Export (client-side CSV from loaded rows) ──
  const handleExport = useCallback(() => {
    const rows = filteredNetworks;
    if (rows.length === 0) return;
    const headers = [
      'ssid',
      'enabled',
      'security',
      'band',
      'vlan_id',
      'hidden',
      'guest_network',
      'client_isolation',
      'band_steering',
      'fast_roaming',
      'rate_limit_enabled',
      'rate_limit_down',
      'rate_limit_up',
    ];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const esc = (val: unknown) => escapeCell(val);
    const csv = [
      headers.join(','),
      ...rows.map((n) =>
        [
          n.ssid,
          n.enabled,
          n.security,
          n.band,
          [vlanText(n), notTaken(n, t)].filter(Boolean).join(': '),
          n.hidden,
          n.guest_network,
          n.client_isolation,
          n.band_steering,
          n.fast_roaming,
          n.rate_limit_enabled,
          n.rate_limit_down ?? '',
          n.rate_limit_up ?? '',
        ]
          .map(esc)
          .join(','),
      ),
    ].join('\n');
    downloadCsv(`wifi-networks-${localDate()}.csv`, csv);
  }, [filteredNetworks, t]);

  // ── Render ──────────────────────────────────────
  // A refresh that failed leaves what was read on the page; only a first read that failed takes its place.
  const stale = <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />;
  const renderContent = () => {
    if (isLoadingError) {
      return (
        <div className="space-y-6">
          <PageHeader
            icon={Wifi}
            title={t('WifiNetworksPage.page.title')}
            description={t('WifiNetworksPage.page.descriptionShort')}
          />
          <ErrorState error={failure} message={t('WifiNetworksPage.page.loadError')} onRetry={() => refetch()} />
        </div>
      );
    }

    if (selectedNetwork) {
      return (
        <div className="space-y-6">
          {stale}
          <WifiDetailPanel
            network={selectedNetwork}
            mayWrite={mayWriteRow(selectedNetwork)}
            onClose={() => selectNetwork(undefined)}
            onEdit={() => setEditingNetwork(selectedNetwork)}
            onToggle={() =>
              toggleMutation.mutate({
                id: selectedNetwork.id,
                enabled: !selectedNetwork.enabled,
              })
            }
          />
        </div>
      );
    }

    return (
      <div className="space-y-6">
        <PageHeader
          icon={Wifi}
          title={t('WifiNetworksPage.page.title')}
          titleBadge={<CapabilityMaturityBadge capabilityId="wifi_radius" />}
          description={t('WifiNetworksPage.page.description')}
          onRefresh={() => refetch()}
          refreshing={isLoading}
          secondaryActions={[{ label: t('WifiNetworksPage.actions.export'), icon: Download, onClick: handleExport, disabled: filteredNetworks.length === 0 }]}
          primaryAction={{
            label: t('WifiNetworksPage.actions.addNetwork'),
            icon: Plus,
            onClick: () => setCreateDialogOpen(true),
            disabled: !mayWrite,
          }}
        />
        {stale}

        <ViewOnlyNote show={!mayWrite} />

        <StatsGrid
          columns={4}
          isLoading={isLoading}
          stats={[
            {
              title: t('WifiNetworksPage.stats.totalNetworks'),
              value: stats.total,
              icon: Wifi,
              variant: 'default',
              description: t('WifiNetworksPage.stats.configuredSsids'),
            },
            {
              title: t('WifiNetworksPage.stats.active'),
              value: stats.active,
              icon: Power,
              variant: 'success',
              description:
                stats.total > 0
                  ? t('WifiNetworksPage.stats.percentEnabled', {
                      percent: Math.round((stats.active / stats.total) * 100),
                    })
                  : t('WifiNetworksPage.stats.noNetworks'),
            },
            {
              title: t('WifiNetworksPage.stats.guest'),
              value: stats.guest,
              icon: Globe,
              variant: 'info',
              description: t('WifiNetworksPage.stats.guestSsids'),
            },
            {
              title: t('WifiNetworksPage.stats.hidden'),
              value: stats.hidden,
              icon: EyeOff,
              variant: 'warning',
              description: t('WifiNetworksPage.stats.nonBroadcasting'),
            },
          ]}
        />

        <PageToolbar>
          <SearchBar
            value={searchQuery}
            resultCount={filteredNetworks.length}
            onChange={setSearchQuery}
            placeholder={t('WifiNetworksPage.filters.searchPlaceholder')}
            className="w-full sm:w-auto"
          />
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
              <SelectValue placeholder={t('WifiNetworksPage.filters.allStatuses')} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('WifiNetworksPage.filters.allStatuses')}</SelectItem>
              <SelectItem value="active">{t('WifiNetworksPage.status.active')}</SelectItem>
              <SelectItem value="disabled">{t('WifiNetworksPage.status.disabled')}</SelectItem>
              <SelectItem value="guest">{t('WifiNetworksPage.filters.guestOnly')}</SelectItem>
            </SelectContent>
          </Select>
          <Select value={bandFilter} onValueChange={setBandFilter}>
            <SelectTrigger aria-label={t('common:filterLabels.band')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
              <SelectValue placeholder={t('WifiNetworksPage.filters.allBands')} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('WifiNetworksPage.filters.allBands')}</SelectItem>
              <SelectItem value="2.4ghz">2.4 GHz</SelectItem>
              <SelectItem value="5ghz">5 GHz</SelectItem>
              <SelectItem value="6ghz">6 GHz</SelectItem>
              <SelectItem value="both">{t('WifiNetworksPage.filters.dualBand')}</SelectItem>
            </SelectContent>
          </Select>
          {hasActiveFilters && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setSearchQuery('');
                setStatusFilter('all');
                setBandFilter('all');
              }}
            >
              {t('WifiNetworksPage.filters.clearFilters')}
            </Button>
          )}
        </PageToolbar>

        <DataTable
          data={filteredNetworks} searchQuery={searchQuery}
          columns={columns}
          isLoading={isLoading}
          selectable={mayWrite}
          onSelectionChange={setSelectedRows}
          selectedRows={selectedRows}
          searchable={false}
          itemName={t('WifiNetworksPage.itemNamePlural')}
          getRowId={(row) => row.id}
          getRowLabel={(row) => row.ssid}
        />

        <BulkActionsBar
          selectedCount={selectedRows.length}
          itemName={t('WifiNetworksPage.itemName')}
          onClear={() => setSelectedRows([])}
          actions={[
            {
              label: t('WifiNetworksPage.actions.enable'),
              icon: Power,
              disabled: !selectedRows.every(mayWriteRow),
              onClick: () => {
                selectedRows.forEach((n) =>
                  toggleMutation.mutate({ id: n.id, enabled: true }),
                );
                setSelectedRows([]);
              },
            },
            {
              label: t('WifiNetworksPage.actions.disable'),
              icon: PowerOff,
              disabled: !selectedRows.every(mayWriteRow),
              onClick: () => {
                selectedRows.forEach((n) =>
                  toggleMutation.mutate({ id: n.id, enabled: false }),
                );
                setSelectedRows([]);
              },
            },
            {
              label: t('WifiNetworksPage.actions.delete'),
              icon: Trash2,
              variant: 'destructive',
              disabled: !selectedRows.every(mayWriteRow),
              onClick: async () => {
                if (selectedRows.length === 0) return;
                const targets = [...selectedRows];
                const ok = await confirm({
                  title: t('WifiNetworksPage.confirm.bulkDelete.title', { count: targets.length }),
                  description: t('WifiNetworksPage.confirm.bulkDelete.body'),
                  count: targets.length,
                  items: targets.map((n) => [n.ssid, siteOf(n)].filter(Boolean).join(' · ')),
                  confirmLabel: t('WifiNetworksPage.confirm.bulkDelete.action', { count: targets.length }),
                  destructive: true,
                });
                if (!ok) return;
                targets.forEach((network) => deleteMutation.mutate({ network, inBulk: true }));
                setSelectedRows([]);
              },
            },
          ]}
        />
      </div>
    );
  };

  return (
    <>
      {renderContent()}

      {/* Create Dialog · made new each time, so a network never starts with the last one's name and password */}
      {createDialogOpen && (
        <WifiFormDialog
          open
          onOpenChange={setCreateDialogOpen}
          onSubmit={(d) => createMutation.mutate(d as WifiNetworkCreate)}
          isLoading={createMutation.isPending}
        />
      )}

      {/* Edit Dialog · always rendered (works from detail panel too) */}
      {editingNetwork && (
        <WifiFormDialog
          key={editingNetwork.id}
          open={!!editingNetwork}
          onOpenChange={(open) => !open && setEditingNetwork(undefined)}
          network={editingNetwork}
          onSubmit={(d) =>
            editingNetwork &&
            updateMutation.mutate({
              id: editingNetwork.id,
              data: d as WifiNetworkUpdate,
            })
          }
          isLoading={updateMutation.isPending}
        />
      )}

      {/* Delete Confirmation · always rendered */}
      <AlertDialog
        open={!!deletingNetwork}
        onOpenChange={(open) => !open && setDeletingNetwork(undefined)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('WifiNetworksPage.deleteDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('WifiNetworksPage.deleteDialog.description', {
                ssid: deletingNetwork?.ssid ?? '',
              })}
              <SiteLine name={siteOf(deletingNetwork)} />
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('WifiNetworksPage.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingNetwork && deleteMutation.mutate({ network: deletingNetwork })
              }
              className="bg-destructive hover:bg-destructive/90"
            >
              {deleteMutation.isPending
                ? t('WifiNetworksPage.actions.deleting')
                : t('WifiNetworksPage.actions.deleteNetwork')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

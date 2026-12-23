// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · VoIP Shared Components
 *
 * Status badges, formatters, and small UI pieces reused across VoIP pages.
 */

import {
  CheckCircle, XCircle, AlertCircle, PhoneCall, PhoneIncoming,
  PhoneOutgoing, PhoneOff, Phone, Wifi, WifiOff,
  CircleDot, Wrench, Upload, Download,
  Radar,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import type { PhoneStatus, LifecycleState, ProvisionStatus, ScanStatus } from './types';
import { relativeTime } from '@/lib/relativeTime';
import { formatSpan, formatUnit } from '@/lib/duration';
import { TypeBadge, typeAccent, vendorLabel } from '@/components/ui/type-badge';

// =============================================================================
// Phone Status Badge
// =============================================================================

const STATUS_CONFIG: Record<string, { icon: typeof CheckCircle; labelKey: string; className: string }> = {
  online: { icon: CheckCircle, labelKey: 'phoneStatus.online', className: 'bg-success/10 text-success border-success/20' },
  offline: { icon: XCircle, labelKey: 'phoneStatus.offline', className: 'bg-destructive/10 text-destructive border-destructive/20' },
  in_call: { icon: PhoneCall, labelKey: 'phoneStatus.inCall', className: 'bg-warning/10 text-warning border-warning/20' },
  ringing: { icon: PhoneIncoming, labelKey: 'phoneStatus.ringing', className: 'bg-info/10 text-info border-info/20 animate-pulse' },
  dnd: { icon: PhoneOff, labelKey: 'phoneStatus.dnd', className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  warning: { icon: AlertCircle, labelKey: 'phoneStatus.warning', className: 'bg-warning/10 text-warning border-warning/20' },
  unknown: { icon: AlertCircle, labelKey: 'phoneStatus.unknown', className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
};

export function PhoneStatusBadge({ status }: { status: PhoneStatus }) {
  const { t } = useTranslation('voip');
  const { icon: Icon, labelKey, className } = STATUS_CONFIG[status] || STATUS_CONFIG.unknown;
  return (
    <Badge variant="outline" className={cn('gap-1 whitespace-nowrap', className)}>
      <Icon className="h-3 w-3" />
      {t(`components.${labelKey}`)}
    </Badge>
  );
}

// =============================================================================
// Lifecycle State Badge
// =============================================================================

const LIFECYCLE_CONFIG: Record<string, { icon: typeof CircleDot; labelKey: string; className: string }> = {
  discovered: { icon: Radar, labelKey: 'lifecycle.discovered', className: 'bg-info/10 text-info border-info/20' },
  onboarding: { icon: Upload, labelKey: 'lifecycle.onboarding', className: 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border-cyan-500/20' },
  managed: { icon: CheckCircle, labelKey: 'lifecycle.managed', className: 'bg-success/10 text-success border-success/20' },
  maintenance: { icon: Wrench, labelKey: 'lifecycle.maintenance', className: 'bg-warning/10 text-warning border-warning/20' },
  firmware_updating: { icon: Download, labelKey: 'lifecycle.firmwareUpdating', className: 'bg-purple-500/10 text-purple-700 dark:text-purple-400 border-purple-500/20 animate-pulse' },
  decommissioned: { icon: XCircle, labelKey: 'lifecycle.decommissioned', className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
};

export function LifecycleBadge({ state }: { state?: LifecycleState }) {
  const { t } = useTranslation('voip');
  if (!state) return null;
  const { icon: Icon, labelKey, className } = LIFECYCLE_CONFIG[state] || LIFECYCLE_CONFIG.discovered;
  return (
    <Badge variant="outline" className={cn('gap-1 whitespace-nowrap', className)}>
      <Icon className="h-3 w-3" />
      {t(`components.${labelKey}`)}
    </Badge>
  );
}

// =============================================================================
// Provision Status Badge
// =============================================================================

const PROVISION_CONFIG: Record<string, { labelKey: string; className: string }> = {
  pending: { labelKey: 'provision.pending', className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  generated: { labelKey: 'provision.generated', className: 'bg-info/10 text-info border-info/20' },
  pushed: { labelKey: 'provision.pushed', className: 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border-cyan-500/20' },
  applied: { labelKey: 'provision.applied', className: 'bg-success/10 text-success border-success/20' },
  failed: { labelKey: 'provision.failed', className: 'bg-destructive/10 text-destructive border-destructive/20' },
  stale: { labelKey: 'provision.stale', className: 'bg-warning/10 text-warning border-warning/20' },
};

export function ProvisionBadge({ status }: { status?: ProvisionStatus }) {
  const { t } = useTranslation('voip');
  if (!status) return null;
  const { labelKey, className } = PROVISION_CONFIG[status] || PROVISION_CONFIG.pending;
  return <Badge variant="outline" className={cn('gap-1 whitespace-nowrap', className)}>{t(`components.${labelKey}`)}</Badge>;
}

// =============================================================================
// Scan Status Badge
// =============================================================================

const SCAN_CONFIG: Record<string, { labelKey: string; className: string }> = {
  pending: { labelKey: 'scan.pending', className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  running: { labelKey: 'scan.running', className: 'bg-info/10 text-info border-info/20 animate-pulse' },
  completed: { labelKey: 'scan.completed', className: 'bg-success/10 text-success border-success/20' },
  failed: { labelKey: 'scan.failed', className: 'bg-destructive/10 text-destructive border-destructive/20' },
  cancelled: { labelKey: 'scan.cancelled', className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useTranslation('voip');
  const { labelKey, className } = SCAN_CONFIG[status] || SCAN_CONFIG.pending;
  return <Badge variant="outline" className={cn('gap-1 whitespace-nowrap', className)}>{t(`components.${labelKey}`)}</Badge>;
}

// =============================================================================
// Call Direction Badge
// =============================================================================

export function CallDirectionBadge({ direction }: { direction: 'inbound' | 'outbound' | 'internal' }) {
  const { t } = useTranslation('voip');
  const config = {
    inbound: { icon: PhoneIncoming, label: t('components.callDirection.inbound'), className: 'text-info' },
    outbound: { icon: PhoneOutgoing, label: t('components.callDirection.outbound'), className: 'text-success' },
    internal: { icon: Phone, label: t('components.callDirection.internal'), className: 'text-muted-foreground' },
  };
  const { icon: Icon, label, className } = config[direction] || config.internal;
  return (
    <div className={cn('flex items-center gap-1', className)}>
      <Icon className="h-4 w-4" />
      <span className="text-xs font-medium">{label}</span>
    </div>
  );
}

// =============================================================================
// Call Status Badge
// =============================================================================

export function CallStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('voip');
  const cfg: Record<string, { label: string; className: string }> = {
    answered: { label: t('components.callStatus.answered'), className: 'bg-success/10 text-success border-success/20' },
    // FreePBX CDR dispositions emit 'completed' for an answered call, treat it as answered.
    completed: { label: t('components.callStatus.completed'), className: 'bg-success/10 text-success border-success/20' },
    missed: { label: t('components.callStatus.missed'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    no_answer: { label: t('components.callStatus.noAnswer'), className: 'bg-warning/10 text-warning border-warning/20' },
    busy: { label: t('components.callStatus.busy'), className: 'bg-warning/10 text-warning border-warning/20' },
    voicemail: { label: t('components.callStatus.voicemail'), className: 'bg-purple-500/10 text-purple-700 dark:text-purple-400 border-purple-500/20' },
    failed: { label: t('components.callStatus.failed'), className: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  };
  const { label, className } = cfg[status] || cfg.failed;
  return <Badge variant="outline" className={cn('gap-1 whitespace-nowrap', className)}>{label}</Badge>;
}

// =============================================================================
// PBX Type Badge
// =============================================================================

export function PBXTypeBadge({ type }: { type: string }) {
  const { t } = useTranslation('voip');
  // The shared registry's colours (this badge and the VoIP page's own copy gave FreePBX blue and orange).
  const known = ['freepbx', 'asterisk', '3cx', 'freeswitch'].includes(type);
  return known
    ? <TypeBadge type={type} hideIcon />
    : <TypeBadge type="unknown" hideIcon>{t('components.pbxType.other')}</TypeBadge>;
}

// =============================================================================
// SIP Registration Indicator
// =============================================================================

// Registered or not is said in words, not by colour alone; a phone that has not reported it reads "-" (it used to
// leave its row blank).
export function SIPIndicator({ registered }: { registered?: boolean | null }) {
  const { t } = useTranslation('voip');
  if (registered === undefined || registered === null) {
    return <span className="text-xs text-muted-foreground" title={t('components.sip.unknown')}>-</span>;
  }
  return registered ? (
    <div className="flex items-center gap-1 text-success" title={t('components.sip.registered')}>
      <Wifi className="h-3.5 w-3.5" aria-hidden="true" />
      <span className="text-xs">SIP</span>
      <span className="sr-only">{t('components.sip.registered')}</span>
    </div>
  ) : (
    <div className="flex items-center gap-1 text-destructive" title={t('components.sip.notRegistered')}>
      <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
      <span className="text-xs">SIP</span>
      <span className="sr-only">{t('components.sip.notRegistered')}</span>
    </div>
  );
}

// =============================================================================
// Vendor Icon
// =============================================================================

export function VendorLabel({ vendor }: { vendor?: string }) {
  if (!vendor) return <span className="text-muted-foreground">-</span>;
  // The maker's colour as a dot (from the shared registry); the name stays in the text colour, readable on both
  // themes (green and orange names were about 2:1 on the light card).
  return (
    <span className="inline-flex items-center gap-1.5 text-sm font-medium">
      <span className={cn('h-2 w-2 shrink-0 rounded-full bg-current', typeAccent(vendor))} aria-hidden="true" />
      {vendorLabel(vendor)}
    </span>
  );
}

// =============================================================================
// Duration Formatter
// =============================================================================

export function formatDuration(seconds: number): string {
  if (!seconds || seconds < 0) return formatUnit(0, 'second');
  return formatSpan(seconds, { smallest: 'second' });
}

export function formatUptime(seconds: number | undefined): string {
  if (!seconds) return '-';
  return formatSpan(seconds);
}

export function formatTimeAgo(dateStr: string | undefined): string {
  return relativeTime(dateStr) ?? '-';
}

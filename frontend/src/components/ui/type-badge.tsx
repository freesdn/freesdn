// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Design System - Type Badge
 *
 * Centralized vendor / device-type / protocol indicator.
 * Replaces page-local TypeBadge implementations that hardcoded vendor colors.
 *
 * Vendor brand colors are an intentional exception to the strict color-token
 * rule (decorative tints). They live in ONE map here so the UI is consistent
 * and rebrandable.
 *
 * Usage:
 *   <TypeBadge type="omada" />
 *   <TypeBadge type="opnsense">OPNsense</TypeBadge>
 *   <TypeBadge type="custom" label="ACME" icon={Server} />
 */

import { Server, type LucideIcon } from 'lucide-react';
import i18next from 'i18next';
import { useTranslation } from 'react-i18next';
import { cn } from '../../lib/utils';

type TypeKey =
  // SDN controllers
  | 'omada'
  | 'unifi'
  | 'meraki'
  | 'aruba'
  | 'mist'
  // Firewalls / gateways
  | 'opnsense'
  | 'pfsense'
  | 'mikrotik'
  | 'fortinet'
  | 'sophos'
  // Cameras / NVR
  | 'hikvision'
  | 'axis'
  | 'dahua'
  | 'generic_onvif'
  // Hypervisors
  | 'proxmox'
  | 'vmware'
  | 'xcpng'
  // Storage
  | 'truenas'
  | 'synology'
  | 'qnap'
  // PBX / VoIP
  | 'freepbx'
  | 'grandstream'
  | 'asterisk'
  | '3cx'
  | 'freeswitch'
  // IP phones
  | 'yealink'
  | 'polycom'
  | 'fanvil'
  | 'snom'
  // Generic
  | 'openwrt'
  | 'generic_snmp'
  | 'generic_ssh'
  | 'unknown';

interface TypeMeta {
  label: string;
  /** tone class · using `bg-{color}/10 text-{color}` pattern */
  tone: string;
}

const TYPE_REGISTRY: Record<TypeKey, TypeMeta> = {
  // SDN controllers
  omada:         { label: 'TP-Link Omada', tone: 'bg-blue-500/10 text-blue-600 dark:text-blue-400' },
  unifi:         { label: 'Ubiquiti UniFi', tone: 'bg-sky-500/10 text-sky-600 dark:text-sky-400' },
  meraki:        { label: 'Cisco Meraki', tone: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' },
  aruba:         { label: 'Aruba', tone: 'bg-orange-500/10 text-orange-600 dark:text-orange-400' },
  mist:          { label: 'Juniper Mist', tone: 'bg-teal-500/10 text-teal-600 dark:text-teal-400' },

  // Firewalls
  opnsense:      { label: 'OPNsense', tone: 'bg-orange-500/10 text-orange-600 dark:text-orange-400' },
  pfsense:       { label: 'pfSense', tone: 'bg-red-500/10 text-red-600 dark:text-red-400' },
  mikrotik:      { label: 'MikroTik', tone: 'bg-blue-500/10 text-blue-600 dark:text-blue-400' },
  fortinet:      { label: 'Fortinet', tone: 'bg-red-500/10 text-red-600 dark:text-red-400' },
  sophos:        { label: 'Sophos', tone: 'bg-indigo-500/10 text-indigo-600 dark:text-indigo-400' },

  // Cameras
  hikvision:     { label: 'Hikvision', tone: 'bg-red-500/10 text-red-600 dark:text-red-400' },
  axis:          { label: 'Axis', tone: 'bg-yellow-500/10 text-yellow-600 dark:text-yellow-400' },
  dahua:         { label: 'Dahua', tone: 'bg-amber-500/10 text-amber-600 dark:text-amber-400' },
  generic_onvif: { label: 'ONVIF', tone: 'bg-purple-500/10 text-purple-600 dark:text-purple-400' },

  // Hypervisors
  proxmox:       { label: 'Proxmox', tone: 'bg-orange-500/10 text-orange-600 dark:text-orange-400' },
  vmware:        { label: 'VMware', tone: 'bg-blue-500/10 text-blue-600 dark:text-blue-400' },
  xcpng:         { label: 'XCP-ng', tone: 'bg-purple-500/10 text-purple-600 dark:text-purple-400' },

  // Storage
  truenas:       { label: 'TrueNAS', tone: 'bg-red-500/10 text-red-600 dark:text-red-400' },
  synology:      { label: 'Synology', tone: 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-400' },
  qnap:          { label: 'QNAP', tone: 'bg-violet-500/10 text-violet-600 dark:text-violet-400' },

  // PBX
  freepbx:       { label: 'FreePBX', tone: 'bg-green-500/10 text-green-600 dark:text-green-400' },
  grandstream:   { label: 'Grandstream', tone: 'bg-blue-500/10 text-blue-600 dark:text-blue-400' },
  asterisk:      { label: 'Asterisk', tone: 'bg-red-500/10 text-red-600 dark:text-red-400' },
  '3cx':         { label: '3CX', tone: 'bg-sky-500/10 text-sky-600 dark:text-sky-400' },
  freeswitch:    { label: 'FreeSWITCH', tone: 'bg-indigo-500/10 text-indigo-600 dark:text-indigo-400' },

  // IP phones
  yealink:       { label: 'Yealink', tone: 'bg-green-500/10 text-green-600 dark:text-green-400' },
  polycom:       { label: 'Polycom', tone: 'bg-orange-500/10 text-orange-600 dark:text-orange-400' },
  fanvil:        { label: 'Fanvil', tone: 'bg-purple-500/10 text-purple-600 dark:text-purple-400' },
  snom:          { label: 'Snom', tone: 'bg-red-500/10 text-red-600 dark:text-red-400' },

  // Generic
  openwrt:       { label: 'OpenWrt', tone: 'bg-blue-500/10 text-blue-600 dark:text-blue-400' },
  generic_snmp:  { label: 'SNMP', tone: 'bg-muted text-muted-foreground' },
  generic_ssh:   { label: 'SSH', tone: 'bg-muted text-muted-foreground' },
  unknown:       { label: 'Unknown', tone: 'bg-muted text-muted-foreground' },
};

/**
 * The brand colour as a text colour, for a dot or an icon beside a vendor's name (the vendor picker, Add gateway).
 * The same colour as the badge; pages kept their own copies, which disagreed (pfSense blue on one, red on another).
 */
const TYPE_ACCENT: Partial<Record<TypeKey, string>> = {
  omada: 'text-blue-500',
  unifi: 'text-sky-500',
  meraki: 'text-emerald-500',
  aruba: 'text-orange-500',
  mist: 'text-teal-500',
  opnsense: 'text-orange-500',
  pfsense: 'text-red-500',
  mikrotik: 'text-blue-500',
  fortinet: 'text-red-500',
  sophos: 'text-indigo-500',
  hikvision: 'text-red-500',
  axis: 'text-yellow-500',
  dahua: 'text-amber-500',
  generic_onvif: 'text-purple-500',
  proxmox: 'text-orange-500',
  vmware: 'text-blue-500',
  xcpng: 'text-purple-500',
  truenas: 'text-red-500',
  synology: 'text-cyan-500',
  qnap: 'text-violet-500',
  freepbx: 'text-green-500',
  grandstream: 'text-blue-500',
  asterisk: 'text-red-500',
  '3cx': 'text-sky-500',
  freeswitch: 'text-indigo-500',
  yealink: 'text-green-500',
  polycom: 'text-orange-500',
  fanvil: 'text-purple-500',
  snom: 'text-red-500',
  openwrt: 'text-blue-500',
};

/** Company names some reads use for a product in the registry (discovery drivers report the maker). */
const TONE_ALIASES: Record<string, TypeKey> = {
  'tp-link': 'omada',
  tplink: 'omada',
  ubiquiti: 'unifi',
  netgate: 'pfsense',
  deciso: 'opnsense',
  poly: 'polycom',
};

function registryKey(type: string): TypeKey | undefined {
  const key = type.toLowerCase();
  if (key in TYPE_REGISTRY) return key as TypeKey;
  return TONE_ALIASES[key];
}

/** The vendor's accent colour (`text-*`); muted for a type with no brand colour. */
export function typeAccent(type: string): string {
  const key = registryKey(type);
  return (key && TYPE_ACCENT[key]) ?? 'text-muted-foreground';
}

/** The vendor's badge tint (a tinted background with the brand text colour), for a box or chip that is not a TypeBadge; muted when unknown. */
export function typeTone(type: string): string {
  const key = registryKey(type);
  return key ? TYPE_REGISTRY[key].tone : 'bg-muted text-muted-foreground';
}

interface TypeBadgeProps {
  /** Type key · looks up label + tone from the registry */
  type: string;
  /** Override the label (default: from registry, falls back to titlecased type) */
  label?: string;
  /** Override children (default: label) */
  children?: React.ReactNode;
  /** Override the icon (default: Server) */
  icon?: LucideIcon;
  /** Hide the icon */
  hideIcon?: boolean;
  /** Compact size variant */
  size?: 'sm' | 'md';
  className?: string;
}

/** Words whose usual spelling is not plain title case (`voip_phone` -> `VoIP Phone`). */
const WORD_CASE: Record<string, string> = {
  ap: 'AP', api: 'API', dhcp: 'DHCP', dns: 'DNS', dvr: 'DVR', iot: 'IoT', lan: 'LAN', nas: 'NAS', nvr: 'NVR', pbx: 'PBX',
  poe: 'PoE', ssid: 'SSID', ups: 'UPS', vlan: 'VLAN', voip: 'VoIP', vpn: 'VPN', wan: 'WAN',
};

function titlecase(s: string): string {
  return s
    .replace(/[_-]/g, ' ')
    .replace(/\b\w+/g, (w) => WORD_CASE[w.toLowerCase()] ?? w.charAt(0).toUpperCase() + w.slice(1));
}

/** Vendor ids reported by devices that are not adapter keys. */
const LABEL_ALIASES: Record<string, string> = {
  'tp-link': 'TP-Link',
  tplink: 'TP-Link',
  ubiquiti: 'Ubiquiti',
  hp: 'HP',
  hpe: 'HPE',
  ixsystems: 'iXsystems',
  // Overlay VPN providers (VPN discovery reports them by id).
  netbird: 'NetBird',
  tailscale: 'Tailscale',
  wireguard: 'WireGuard',
  zerotier: 'ZeroTier',
  onvif: 'ONVIF',
  // An integration type that writes its name in lower case.
  n8n: 'n8n',
};

/**
 * A generic device type in the reader's language (`camera` -> "Cámara"), from `common:DeviceTypeIcon.types`;
 * product and vendor names are not translated. Title case for a type without a translation.
 */
function genericTypeLabel(type: string): string {
  return i18next.t(`common:DeviceTypeIcon.types.${type.toLowerCase()}`, { defaultValue: titlecase(type) });
}

/** Display name for a vendor, adapter or device type id (`opnsense` -> `OPNsense`, `voip_phone` -> "VoIP Phone"). */
export function typeLabel(type: string): string {
  const key = type.toLowerCase();
  // Its registry label is English in every language.
  if (key === 'unknown') return genericTypeLabel(key);
  return (TYPE_REGISTRY as Record<string, TypeMeta>)[key]?.label ?? LABEL_ALIASES[key] ?? genericTypeLabel(type);
}

/**
 * A device's vendor as people write it: a known id is its name (`tp-link` -> `TP-Link`, `hikvision` ->
 * `Hikvision`), another lower-case id is title-cased (`yealink` -> `Yealink`), and free text that already has
 * capitals (an OUI owner such as "Ubiquiti Inc.") is left as it is. Pages printed the raw id ("tp-link TL-SG3428XMP").
 */
export function vendorLabel(vendor: string): string;
export function vendorLabel(vendor: string | null | undefined): string | undefined;
export function vendorLabel(vendor: string | null | undefined): string | undefined {
  if (!vendor) return vendor ?? undefined;
  const key = vendor.toLowerCase();
  if (key === 'unknown') return genericTypeLabel(key);
  const known = (TYPE_REGISTRY as Record<string, TypeMeta>)[key]?.label ?? LABEL_ALIASES[key];
  if (known) return known;
  return /^[a-z0-9_-]+$/.test(vendor) ? titlecase(vendor) : vendor;
}

export function TypeBadge({
  type,
  label,
  children,
  icon: Icon = Server,
  hideIcon = false,
  size = 'md',
  className,
}: TypeBadgeProps) {
  const { t } = useTranslation('common');
  const meta = TYPE_REGISTRY[type as TypeKey] ?? {
    label: genericTypeLabel(type),
    tone: 'bg-muted text-muted-foreground',
  };
  const registryLabel =
    type === 'unknown' ? t('TypeBadge.unknown') : meta.label;
  const labelText = children ?? label ?? registryLabel;

  const sizeClasses =
    size === 'sm'
      ? 'px-1.5 py-0.5 text-[10px] gap-1'
      : 'px-2 py-0.5 text-xs gap-1.5';

  const iconSize = size === 'sm' ? 'h-3 w-3' : 'h-3 w-3';

  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md font-medium whitespace-nowrap',
        meta.tone,
        sizeClasses,
        className,
      )}
    >
      {!hideIcon && <Icon className={cn(iconSize, 'flex-shrink-0')} />}
      {labelText && <span>{labelText}</span>}
    </span>
  );
}

export type { TypeKey };

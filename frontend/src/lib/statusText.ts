// Display text for a status / severity / state value that comes from the API as a raw enum ("partially_failed").
// Known values translate through common:statusValues; anything else is humanised ("Partially failed") rather than
// shown as a code. Pass the component's own t: the key carries its namespace.
type Translate = (key: string, opts: { defaultValue: string }) => string;

export function humanizeValue(value: string): string {
  const spaced = value.replace(/[_-]+/g, ' ').trim();
  return spaced ? spaced.charAt(0).toUpperCase() + spaced.slice(1) : value;
}

const ACRONYMS = new Set([
  'ac', 'api', 'arp', 'bgp', 'cpu', 'dhcp', 'dns', 'gps', 'http', 'https', 'id', 'ip', 'ipv4', 'ipv6', 'lan', 'mac',
  'mfa', 'mtu', 'nat', 'ntp', 'nvr', 'pbx', 'poe', 'rtp', 'rx', 'sip', 'snmp', 'ssh', 'ssid', 'ssl', 'sso', 'tls', 'tx',
  'url', 'uuid', 'vlan', 'vpn', 'wan', 'wan2',
]);

/**
 * A raw field name as a label, in sentence case: "ip_address" -> "IP address". CSS `capitalize` on the raw key gave
 * "Ip Address", title case and a wrong acronym. "channelWidth", as Omada writes it, reads like "channel_width"; a name
 * that begins with a capital ("WireGuard") is left as it is.
 */
export function keyLabel(key: string): string {
  const parts = /^[a-z]/.test(key) ? key.replace(/([a-z\d])([A-Z])(?=[a-z])/g, (_, a: string, b: string) => `${a} ${b.toLowerCase()}`) : key;
  const words = parts.replace(/[_-]+/g, ' ').trim().split(/\s+/);
  if (!words[0]) return key;
  return words
    .map((w, i) => {
      if (ACRONYMS.has(w.toLowerCase())) return w.toUpperCase();
      return i === 0 ? w.charAt(0).toUpperCase() + w.slice(1) : w;
    })
    .join(' ');
}

/** The label of a field of a device's own answer: the usual ones in the reader's language, any other by its name. */
export function fieldLabel(t: Translate, key: string): string {
  const id = key.replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase();
  return t(`common:fieldLabels.${id}`, { defaultValue: keyLabel(key) });
}

export function statusText(t: Translate, value: string | null | undefined): string {
  if (value == null || value === '') return '-';
  const v = String(value);
  return t(`common:statusValues.${v.toLowerCase()}`, { defaultValue: humanizeValue(v) });
}

/** "login_failed" -> "Failed Login", translated through common:securityEventTypes; unknown codes are title-cased. */
export function securityEventText(t: Translate, code: string | null | undefined): string {
  if (code == null || code === '') return '-';
  const fallback = humanizeValue(code).replace(/\b\w/g, (c) => c.toUpperCase());
  return t(`common:securityEventTypes.${code.toLowerCase()}`, { defaultValue: fallback });
}

/**
 * The verb of an audit action ("credential.delete" -> "Delete"), through common:auditActions; the resource is
 * shown beside it already. Unknown verbs are humanised instead of title-casing the raw id ("Credential.Delete").
 */
export function auditActionText(t: Translate, action: string | null | undefined): string {
  if (action == null || action === '') return '-';
  const verb = action.split('.').pop() ?? action;
  return t(`common:auditActions.${verb.toLowerCase()}`, { defaultValue: keyLabel(verb) });
}

/**
 * An alert type ("threshold", "network.wan.latency") as text, translated through common:alertTypes; one it does not
 * know shows its last two parts in words ("WAN latency"). The raw id read as code on the dashboard.
 */
export function alertTypeText(t: Translate, type: string | null | undefined): string {
  if (type == null || type === '') return '-';
  const parts = type.split('.');
  const tail = parts.slice(-2).join(' ');
  return t(`common:alertTypes.${type.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`, { defaultValue: keyLabel(tail) });
}

/** A notification's category ("network"), translated through common:notificationCategories. */
export function notificationCategoryText(t: Translate, category: string | null | undefined): string {
  if (category == null || category === '') return '-';
  return t(`common:notificationCategories.${category.toLowerCase()}`, { defaultValue: keyLabel(category) });
}

/** An audit resource type ("dns_record"), translated through common:resourceTypes; unknown types are humanised. */
export function resourceTypeText(t: Translate, type: string | null | undefined): string {
  if (type == null || type === '') return '-';
  // "voip.phone": the part after the dot is the kind.
  const kind = type.split('.').pop() || type;
  return t(`common:resourceTypes.${kind.toLowerCase()}`, { defaultValue: keyLabel(kind) });
}

export type StatusTone = 'success' | 'warning' | 'destructive' | 'muted';

const TONE_SUCCESS = new Set(['online', 'up', 'connected', 'active', 'running', 'healthy', 'ok', 'enabled', 'succeeded', 'success', 'completed']);
const TONE_DESTRUCTIVE = new Set(['offline', 'down', 'disconnected', 'error', 'failed', 'failure', 'unreachable', 'unhealthy', 'critical']);
const TONE_WARNING = new Set(['degraded', 'warning', 'warnings', 'pending', 'adopting', 'provisioning', 'updating', 'upgrading', 'syncing', 'connecting', 'retrying', 'stale', 'partial', 'maintenance', 'heartbeat_missed', 'isolated']);

/**
 * The tone of a status value, so a third state is not drawn as one of two. A list that showed every device that was
 * not online as a red "Offline" called degraded and adopting devices offline. Unknown values are muted.
 */
export function statusTone(value: string | null | undefined): StatusTone {
  const v = String(value ?? '').toLowerCase();
  if (TONE_SUCCESS.has(v)) return 'success';
  if (TONE_DESTRUCTIVE.has(v)) return 'destructive';
  if (TONE_WARNING.has(v)) return 'warning';
  return 'muted';
}

/** Token classes per tone (dark and light). */
export const STATUS_TONE_TEXT: Record<StatusTone, string> = {
  success: 'text-success', warning: 'text-warning', destructive: 'text-destructive', muted: 'text-muted-foreground',
};
export const STATUS_TONE_DOT: Record<StatusTone, string> = {
  success: 'bg-success', warning: 'bg-warning', destructive: 'bg-destructive', muted: 'bg-muted-foreground',
};

/**
 * A message from the backend or the browser set inside a sentence that ends it ("... unavailable: {{reason}}. Use
 * ..."). The message usually ends with its own full stop, so the page printed "device.. Use". Drops the final stop.
 */
export function asClause(text: string): string {
  return text.trim().replace(/[\s.。]+$/u, '');
}

/** What an agent scans for ("quick", "full"), as the schedule form names it. */
export function scanTypeText(t: Translate, type: string | null | undefined): string {
  if (type == null || type === '') return '-';
  return t(`common:AgentSchedulesPanel.scanTypes.${type}`, { defaultValue: humanizeValue(type) });
}

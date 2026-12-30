// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo fixtures for automation, device config backups, drivers, the AI
 * assistant and Fabric connections.
 *
 * Honesty rules kept here:
 * - automation rules use only the trigger types with a live driver (event,
 *   manual) and only action types with a registered handler
 *   (app/services/automation.py), on events the platform publishes;
 * - config backup targets are OPNsense and OpenWrt gateways only, the two
 *   vendors the capture service can export (GATEWAY_FORMATS);
 * - drivers are the backend's DRIVER_REGISTRY, verbatim (parity-tested);
 * - the AI providers are the ones governance knows (openai, anthropic,
 *   ollama); the demo org runs a local model under the local_only policy.
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import type { AutomationExecution, AutomationRule } from '@/lib/api/types';
import type { FabricConnection, FabricRun } from '@/lib/api/fabric';
import { demoIds, demoUser } from './identity';
import { demoAdapterMaturity } from './adapterMaturity';

const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();
const uuid = (prefix: string, n: number) => `${prefix}-0000-4000-8000-${String(n).padStart(12, '0')}`;

// ── Automation ──────────────────────────────────────────────────────────────
const rule = (
  n: number,
  name: string,
  description: string,
  trigger_type: 'event' | 'manual',
  trigger_config: Record<string, unknown>,
  actions: { action_type: string; params?: Record<string, unknown> }[],
  status: AutomationRule['status'],
  trigger_count: number,
  lastMin: number | null,
  conditions: Record<string, unknown> | undefined = undefined,
): AutomationRule => ({
  id: uuid('a1000000', n),
  name,
  description,
  organization_id: demoIds.org,
  trigger_type,
  trigger_config,
  conditions,
  // The backend's Action.to_dict() shape. The frontend AutomationAction type
  // is stale (id/order/retry fields the API never sends); see the UI review.
  actions: actions.map((a) => ({ action_type: a.action_type, params: a.params ?? {}, delay_seconds: 0, continue_on_error: true })) as unknown as AutomationRule['actions'],
  status,
  priority: 100 - n * 5,
  cooldown_seconds: 300,
  max_triggers_per_hour: 30,
  trigger_count,
  last_triggered: lastMin === null ? null : iso(lastMin),
  created_at: iso(60 * 24 * (70 - n * 6)),
  updated_at: iso(60 * 24 * (n + 1)),
});

export const automationRules: AutomationRule[] = [
  rule(1, 'Camera offline: snapshot and alert', 'Raise a warning alert and tell the security team in the app when a camera drops.', 'event', { event_pattern: 'camera.status.offline' },
    [{ action_type: 'alert.create', params: { severity: 'warning', title: 'Camera offline: {{camera_name}}' } }, { action_type: 'notify.in_app', params: { role: 'operator' } }], 'active', 37, 95),
  rule(2, 'Core switch down: page on-call', 'Core and aggregation switches only.', 'event', { event_pattern: 'device.status.changed' },
    [{ action_type: 'notify.slack', params: { channel: '#noc-oncall' } }, { action_type: 'notify.email', params: { to: 'oncall@example.com' } }], 'active', 4, 60 * 26,
    { logic: 'and', conditions: [{ field: 'device_type', operator: 'eq', value: 'switch' }, { field: 'status', operator: 'eq', value: 'offline' }] }),
  rule(3, 'VPN tunnel down: open an alert', 'One alert per tunnel; the restore rule resolves it.', 'event', { event_pattern: 'vpn.connection.down' },
    [{ action_type: 'alert.create', params: { severity: 'critical', title: 'VPN down: {{connection_name}}' } }], 'active', 6, 47),
  rule(4, 'VPN restored: resolve the alert', 'Pairs with "VPN tunnel down".', 'event', { event_pattern: 'vpn.connection.restored' },
    [{ action_type: 'alert.resolve', params: { match: 'VPN down: {{connection_name}}' } }], 'active', 5, 60 * 26),
  rule(5, 'Lockdown: lobby cameras to door presets', 'Run by hand from the security desk.', 'manual', {},
    [{ action_type: 'camera.ptz', params: { preset: 'door', group: 'Lobby' } }, { action_type: 'camera.snapshot', params: { group: 'Lobby' } }], 'active', 2, 60 * 24 * 9),
  rule(6, 'Sort syslog bursts with the local model', 'Classifies warning-level syslog into hardware, config and security buckets.', 'event', { event_pattern: 'collector.syslog.received' },
    [{ action_type: 'llm.classify', params: { labels: ['hardware', 'config', 'security', 'noise'] } }, { action_type: 'notify.webhook', params: { webhook: 'SIEM: security stream' } }], 'paused', 1_204, 60 * 30),
  rule(7, 'Controller unreachable: Fabric diagnostics', 'Runs the controller health operation and posts the result.', 'event', { event_pattern: 'controller.unreachable' },
    [{ action_type: 'fabric.operation', params: { operation_id: 'fabric.notify' } }], 'disabled', 0, null),
];

const execOk = (ruleIdx: number, minutesAgo: number, n: number): AutomationExecution => ({
  id: uuid('a2000000', n),
  rule_id: automationRules[ruleIdx].id,
  rule_name: automationRules[ruleIdx].name,
  success: true,
  triggered_at: iso(minutesAgo),
  error: null,
  actions_executed: automationRules[ruleIdx].actions.map((a) => ({ action_type: a.action_type, success: true })),
  duration_ms: 180 + ((n * 53) % 900),
});

export const automationExecutions: AutomationExecution[] = [
  execOk(0, 95, 1),
  execOk(2, 47, 2),
  { ...execOk(5, 60 * 30, 3), success: false, error: 'llm.classify: the local model did not answer within 30 s', actions_executed: [{ action_type: 'llm.classify', success: false }], actions_failed: 1 },
  execOk(5, 60 * 31, 4),
  execOk(0, 60 * 5, 5),
  execOk(1, 60 * 26, 6),
  execOk(3, 60 * 26, 7),
  execOk(0, 60 * 28, 8),
  { ...execOk(1, 60 * 50, 9), success: false, error: 'notify.slack: Slack answered 404 (channel not found)', actions_executed: [{ action_type: 'notify.slack', success: false }, { action_type: 'notify.email', success: true }], actions_failed: 1 },
  execOk(4, 60 * 24 * 9, 10),
  execOk(2, 60 * 24 * 3, 11),
  execOk(3, 60 * 24 * 3 - 5, 12),
  // Newest first, as the API orders them (triggered_at desc).
].sort((a, b) => Date.parse(b.triggered_at) - Date.parse(a.triggered_at));

export function automationSummary() {
  const by = (s: AutomationRule['status']) => automationRules.filter((r) => r.status === s).length;
  return {
    total_rules: automationRules.length,
    active_rules: by('active'),
    paused_rules: by('paused'),
    disabled_rules: by('disabled'),
    error_rules: by('error'),
    total_executions: automationRules.reduce((n, r) => n + r.trigger_count, 0),
    successful_executions: automationRules.reduce((n, r) => n + r.trigger_count, 0) - 41,
    failed_executions: 41,
    by_trigger_type: { event: automationRules.filter((r) => r.trigger_type === 'event').length, manual: automationRules.filter((r) => r.trigger_type === 'manual').length },
  };
}

/** The backend offers only types with a live handler / driver. */
export const automationActionTypes = [
  'alert.create', 'alert.resolve', 'camera.motion_detection', 'camera.ptz', 'camera.reboot', 'camera.snapshot',
  'fabric.operation', 'llm.classify', 'llm.extract', 'llm.summarize', 'notify.email', 'notify.in_app', 'notify.slack', 'notify.webhook',
].map((value) => ({ value, label: value.replace(/_/g, ' ').replace(/\b\w/g, (m) => m.toUpperCase()) }));

export const automationTriggerTypes = ['event', 'manual'].map((value) => ({ value, label: value[0].toUpperCase() + value.slice(1) }));

// ── Device config backups (OPNsense and OpenWrt gateways only) ──────────────
export const configBackupTargets: S['ConfigBackupTargetResponse'][] = [
  { id: uuid('b7000000', 1), source_kind: 'gateway', source_id: demoIds.opnsense, vendor: 'opnsense', display_name: 'HQ Edge (OPNsense CARP pair)', site_id: demoIds.hq, enabled: true, interval_hours: 24, retention_versions: 30, next_due_at: iso(-60 * 9), last_attempt_at: iso(60 * 15), last_success_at: iso(60 * 15), last_changed_at: iso(60 * 39), last_status: 'unchanged', last_error_code: null, consecutive_failures: 0, capture_running: false, latest_version: 14, latest_captured_at: iso(60 * 39) },
  { id: uuid('b7000000', 2), source_kind: 'gateway', source_id: uuid('e0000009', 1), vendor: 'openwrt', display_name: 'HQ-ANNEX-GW-01', site_id: demoIds.hq, enabled: true, interval_hours: 24, retention_versions: 30, next_due_at: iso(-60 * 4), last_attempt_at: iso(60 * 20), last_success_at: iso(60 * 20), last_changed_at: iso(60 * 20), last_status: 'changed', last_error_code: null, consecutive_failures: 0, capture_running: false, latest_version: 6, latest_captured_at: iso(60 * 20) },
  { id: uuid('b7000000', 3), source_kind: 'gateway', source_id: uuid('e0000009', 2), vendor: 'openwrt', display_name: 'BR-LTE-GW-01', site_id: demoIds.branch, enabled: true, interval_hours: 12, retention_versions: 60, next_due_at: iso(-35), last_attempt_at: iso(60 * 11), last_success_at: iso(60 * 59), last_changed_at: iso(60 * 24 * 6), last_status: 'failed', last_error_code: 'invalid_response', consecutive_failures: 4, capture_running: false, latest_version: 3, latest_captured_at: iso(60 * 24 * 6) },
];

const formatFor = (vendor: string) => (vendor === 'opnsense' ? 'opnsense-config-xml' : 'openwrt-sysupgrade');

/** What the list says of a version and what its comparison shows are one count. */
const DIFF_COUNTS = { added: 3, removed: 1 };

export function configBackupVersions(targetId: string): S['ConfigSnapshotResponse'][] {
  const t = configBackupTargets.find((x) => x.id === targetId);
  if (!t || !t.latest_version) return [];
  return Array.from({ length: t.latest_version }, (_, i) => {
    const version = t.latest_version! - i;
    return {
      id: `${targetId.slice(0, 8)}-v${version}`,
      version,
      captured_at: iso(60 * 39 + i * 60 * 24 * 3),
      format: formatFor(t.vendor),
      size_bytes: t.vendor === 'opnsense' ? 182_000 + version * 311 : 41_000 + version * 97,
      trigger: i === 2 ? 'manual' : 'scheduled',
      summary: version === 1 ? null : DIFF_COUNTS,
    };
  });
}

export function configBackupContent(targetId: string, version: number): S['ConfigSnapshotContentResponse'] | null {
  const v = configBackupVersions(targetId).find((x) => x.version === version);
  if (!v) return null;
  const content = v.format === 'opnsense-config-xml'
    ? '<?xml version="1.0"?>\n<opnsense>\n  <system>\n    <hostname>hq-fw-01</hostname>\n    <domain>example.com</domain>\n    <user><name>root</name><password>[hidden]</password></user>\n  </system>\n  <interfaces>\n    <lan><if>igc1</if><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></lan>\n  </interfaces>\n</opnsense>\n'
    : "config system\n\toption hostname 'hq-annex-gw-01'\n\toption timezone 'CST6CDT,M3.2.0,M11.1.0'\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '10.10.0.6'\n\toption netmask '255.255.255.0'\n\nconfig wifi-iface 'default_radio0'\n\toption key '[hidden]'\n";
  return { ...v, content, redacted: true };
}

export function configBackupDiff(targetId: string, version: number): S['ConfigDiffResponse'] {
  return {
    target_id: targetId,
    from_version: version > 1 ? version - 1 : null,
    to_version: version,
    lines: configBackupTargets.find((x) => x.id === targetId)?.vendor === 'opnsense'
      ? ['--- a', '+++ b', '@@ -118,5 +118,7 @@', '       <descr>Voice VLAN</descr>', '-      <dnsserver>10.10.0.1</dnsserver>', '+      <dnsserver>10.10.0.1</dnsserver>', '+      <dnsserver>10.50.0.53</dnsserver>', '+      <!-- added by the change board, CHG-2291 -->']
      : ['--- a', '+++ b', '@@ -12,4 +12,6 @@', "   option ipaddr '10.10.0.6'", "-  option dns '10.10.0.1'", "+  option dns '10.10.0.1 10.50.0.53'", "+  option ip6assign '60'", '+  # added by the change board, CHG-2291'],
    truncated: false,
    ...DIFF_COUNTS,
    redacted: true,
  };
}

// ── AI assistant ────────────────────────────────────────────────────────────
export const aiProviders: S['ProviderConfigResponse'][] = [
  { provider: 'ollama', is_enabled: true, default_model: 'llama3.1:8b', base_url: 'http://10.50.20.40:11434', api_key_set: false, settings: { temperature: 0.2 }, llm_org_policy: 'local_only', monthly_token_budget: 2_000_000, tokens_used_this_month: 412_300 },
  { provider: 'anthropic', is_enabled: false, default_model: null, base_url: null, api_key_set: false, settings: {}, llm_org_policy: 'local_only', monthly_token_budget: 2_000_000, tokens_used_this_month: 0 },
];

export const aiGovernanceUsage = {
  llm_org_policy: 'local_only',
  monthly_token_budget: 2_000_000,
  tokens_used_this_month: 412_300,
  percentage_used: 20.6,
  budget_remaining: 1_587_700,
};

const OPS = ['classify', 'summarize', 'extract'] as const;
export const aiCallLogs = Array.from({ length: 46 }, (_, i) => ({
  id: uuid('a3000000', i + 1),
  provider: 'ollama',
  model: 'llama3.1:8b',
  operation: OPS[i % 3],
  input_fields_sent: OPS[i % 3] === 'classify' ? ['message', 'hostname', 'severity'] : ['title', 'description'],
  prompt_tokens: 380 + ((i * 97) % 900),
  completion_tokens: 40 + ((i * 31) % 260),
  success: i % 17 !== 5,
  error: i % 17 === 5 ? 'The model did not answer within 30 s' : null,
  latency_ms: 900 + ((i * 211) % 4200),
  rule_id: OPS[i % 3] === 'classify' ? automationRules[5].id : null,
  created_at: iso(12 + i * 41),
}));

export function aiCallLogPage(q: Record<string, unknown>) {
  const size = Math.max(1, Number(q.size) || 20);
  const page = Math.max(1, Number(q.page) || 1);
  return { logs: aiCallLogs.slice((page - 1) * size, page * size), total: aiCallLogs.length };
}

export const aiConversations: S['ConversationSummary'][] = [
  { id: uuid('a4000000', 1), title: 'What keeps going on and off at HQ?', provider: 'ollama', model: 'llama3.1:8b', total_tokens: 2_610, message_count: 4, created_at: iso(60 * 3) },
  { id: uuid('a4000000', 2), title: 'Which APs are still on the old firmware?', provider: 'ollama', model: 'llama3.1:8b', total_tokens: 2_940, message_count: 4, created_at: iso(60 * 20) },
  { id: uuid('a4000000', 3), title: 'Is HQ-Core-SW-01 still too hot?', provider: 'ollama', model: 'llama3.1:8b', total_tokens: 2_380, message_count: 4, created_at: iso(60 * 24 * 2) },
  { id: uuid('a4000000', 4), title: 'Which VLANs does the HQ site use?', provider: 'ollama', model: 'llama3.1:8b', total_tokens: 3_105, message_count: 4, created_at: iso(60 * 24 * 4) },
  { id: uuid('a4000000', 5), title: null, provider: 'ollama', model: 'llama3.1:8b', total_tokens: 410, message_count: 2, created_at: iso(60 * 24 * 6) },
];

/** A question, the tool the assistant called, that tool's answer and the reply; without a tool, question and reply. */
const aiThreads: Record<string, { ask: string; tool?: string; args?: object; found?: string; reply: string }> = {
  [aiConversations[0].id]: {
    ask: 'What keeps going on and off at HQ?', tool: 'get_alerts', args: { status: 'active' },
    found: "[WARNING] Device goes on and off: HQ Campus: 7 events matching 'device.status.changed' (threshold: 6).",
    reply: 'HQ Campus had 7 status changes, and the rule fires at 6 in ten minutes. The alert does not say which device it was. The event history of the site does. If it is one switch or access point, look at its cable and its power first.',
  },
  [aiConversations[1].id]: {
    ask: 'Which APs are still on the old firmware?', tool: 'get_devices', args: { device_type: 'access_point' },
    found: '6 × EAP670 on firmware 1.0.13; published: 1.0.15.',
    reply: 'Six EAP670 access points at HQ are still on 1.0.13: HQ-Lobby-AP-01, HQ-Floor1-AP-01, HQ-Floor1-AP-02, HQ-Floor2-AP-01, HQ-Floor2-AP-02 and HQ-Training-AP-01. Version 1.0.15 is published.',
  },
  [aiConversations[2].id]: {
    ask: 'Is HQ-Core-SW-01 still too hot?', tool: 'get_alerts', args: { status: 'active' },
    found: '[CRITICAL] Core switch too hot: HQ-Core-SW-01: device.temperature is 84 (threshold: > 80). Resolved.',
    reply: 'No, that alert is resolved. The switch reported 84 °C, and the rule fires above 80 °C. If it comes back, look at its fans and at the air in the rack.',
  },
  [aiConversations[3].id]: {
    ask: 'Which VLANs does the HQ site use?', tool: 'get_vlans', args: { site: 'HQ Campus' },
    found: '10 Corporate, 20 Guest, 30 Voice, 40 Cameras, 50 IoT / Building, 99 Management',
    reply: 'HQ uses six VLANs: 10 Corporate, 20 Guest, 30 Voice, 40 Cameras, 50 IoT / Building and 99 Management.',
  },
  [aiConversations[4].id]: {
    ask: 'What can you do?',
    reply: 'I can look up devices, alerts, VLANs, site health and the collector\'s logs, and explain what I find.',
  },
};

/** GET /ai/conversations/{id}, in the shape the server stores a thread. */
export function aiConversation(id: string): S['ConversationDetail'] | null {
  const conversation = aiConversations.find((c) => c.id === id);
  const thread = aiThreads[id];
  if (!conversation || !thread) return null;
  const start = new Date(conversation.created_at).getTime();
  const row = (n: number, role: string, content: string | null, extra: object = {}) => ({
    id: `${id}-m${n}`, role, content, tool_calls: null, tool_call_id: null, tool_name: null,
    created_at: new Date(start + n * 4_000).toISOString(), ...extra,
  });
  const messages = thread.tool
    ? [
        row(0, 'user', thread.ask),
        row(1, 'assistant', null, {
          tool_calls: [{ id: 'call-1', type: 'function', function: { name: thread.tool, arguments: JSON.stringify(thread.args) } }],
        }),
        row(2, 'tool', thread.found ?? null, { tool_call_id: 'call-1', tool_name: thread.tool }),
        row(3, 'assistant', thread.reply),
      ]
    : [row(0, 'user', thread.ask), row(1, 'assistant', thread.reply)];
  return { ...conversation, messages };
}

// ── Fabric connections (operations and events from the demo Fabric catalogue) ─
export const fabricConnections: FabricConnection[] = [
  { id: uuid('f1000000', 1), organization_id: demoIds.org, name: 'Intrusion at the loading dock: snapshot to the security channel', description: 'Loading dock cameras only.', enabled: true, source_event: 'camera.alert.intrusion', conditions: { logic: 'and', conditions: [{ field: 'camera_name', operator: 'contains', value: 'Loading dock' }] }, steps: [{ operation_id: 'cameras.snapshot', params: { camera_id: '{{trigger.camera_id}}' } }, { operation_id: 'fabric.notify', params: { channels: { in_app: { enabled: true } }, title: 'Intrusion at the loading dock' } }], cooldown_seconds: 120, last_run_at: iso(60 * 9), run_count: 63, created_by: demoUser.id, created_at: iso(60 * 24 * 30), updated_at: iso(60 * 24 * 4) },
  { id: uuid('f1000000', 2), organization_id: demoIds.org, name: 'Pool above 80%: message to the storage team', description: null, enabled: true, source_event: 'storage.capacity.warning', conditions: { logic: 'and', conditions: [{ field: 'capacity_pct', operator: 'gte', value: 80 }] }, steps: [{ operation_id: 'fabric.notify', params: { channels: { in_app: { enabled: true } }, title: 'Storage pool {{trigger.pool}} is filling up' } }], cooldown_seconds: 3_600, last_run_at: iso(60 * 24 * 2), run_count: 4, created_by: demoUser.id, created_at: iso(60 * 24 * 21), updated_at: iso(60 * 24 * 2) },
  { id: uuid('f1000000', 3), organization_id: demoIds.org, name: 'Lobby access point offline: stage a reboot of its switch', description: 'Disabled: it staged a reboot of a healthy switch during a power test.', enabled: false, source_event: 'device.status.changed', conditions: { logic: 'and', conditions: [{ field: 'data.new_status', operator: 'eq', value: 'offline' }, { field: 'device_id', operator: 'eq', value: 'dev-ap-lobby' }] }, steps: [{ operation_id: 'network.device.reboot', params: { controller_id: demoIds.omada, site_id: '{{trigger.site_id}}', macs: ['02:00:00:11:00:05'] }, continue_on_error: false }], cooldown_seconds: 1_800, last_run_at: iso(60 * 24 * 12), run_count: 9, created_by: demoUser.id, created_at: iso(60 * 24 * 40), updated_at: iso(60 * 24 * 12) },
];

/** A connection's newest runs, as many as its counter says (the server returns 50 at most). */
export function fabricRuns(connectionId: string, limit: number): { runs: FabricRun[]; total: number } {
  const c = fabricConnections.find((x) => x.id === connectionId);
  const last = c?.last_run_at ? new Date(c.last_run_at).getTime() : 0;
  const runs = Array.from({ length: Math.min(c?.run_count ?? 0, limit) }, (_, i): FabricRun => {
    const success = i % 7 !== 3;
    return {
      id: uuid('f2000000', Number(connectionId.slice(-2)) * 100 + i),
      connection_id: connectionId,
      source_event_type: c!.source_event,
      trigger_payload: {},
      success,
      // A failed step stops the chain; a device write leaves a staged change.
      steps: (success ? c!.steps : c!.steps.slice(0, 1)).map((s, n) => ({
        operation_id: s.operation_id,
        success,
        ...(success ? {} : { error: `operation ${s.operation_id} failed` }),
        ...(success && s.operation_id === 'network.device.reboot' ? { staged_change_id: uuid('f3000000', i * 10 + n) } : {}),
      })),
      error: null,
      duration_ms: 640 + ((i * 137) % 900),
      created_at: new Date(last - i * 11 * 3_600_000).toISOString(),
    };
  });
  return { runs, total: runs.length };
}

// ── Drivers: GET /discovery/drivers as served: DRIVER_REGISTRY verbatim, plus each adapter manifest's
//    version and maturity.py's read / write grade (generic carries neither). ─────────────────────────
const driverRows: S['DriverDetailsSchema'][] = [
  {
    id: 'omada_controller',
    name: 'TP-Link Omada Controller',
    vendor: 'tp-link',
    adapter_type: 'omada',
    device_types: [
      'omada_controller',
      'access_point',
      'switch',
      'gateway'
    ],
    description: 'TP-Link Omada SDN Controller adapter. Discovers and manages APs, switches, and gateways.',
    capabilities: [
      'discovery',
      'monitoring',
      'firmware',
      'configuration',
      'clients'
    ],
    supported_models: [
      'OC200',
      'OC300',
      'Software Controller'
    ],
    version: '1.0.0'
  },
  {
    id: 'hikvision_isapi',
    name: 'Hikvision ISAPI',
    vendor: 'hikvision',
    adapter_type: 'hikvision',
    device_types: [
      'camera',
      'nvr',
      'dvr'
    ],
    description: 'Hikvision camera/NVR adapter via ISAPI protocol.',
    capabilities: [
      'discovery',
      'monitoring',
      'firmware',
      'streams'
    ],
    supported_models: [
      'DS-2CD series',
      'DS-7600 series',
      'DS-9600 series'
    ],
    version: '1.0.0'
  },
  {
    id: 'opnsense_api',
    name: 'OPNsense Firewall',
    vendor: 'deciso',
    adapter_type: 'opnsense',
    device_types: [
      'firewall',
      'router',
      'gateway'
    ],
    description: 'OPNsense firewall adapter via REST API.',
    capabilities: [
      'discovery',
      'monitoring',
      'firewall_rules',
      'vpn',
      'dhcp'
    ],
    supported_models: [
      'OPNsense 23.x',
      'OPNsense 24.x'
    ],
    version: '1.0.0'
  },
  {
    id: 'pfsense_api',
    name: 'pfSense Firewall',
    vendor: 'netgate',
    adapter_type: 'pfsense',
    device_types: [
      'firewall',
      'router',
      'gateway'
    ],
    description: 'pfSense firewall adapter via REST API.',
    capabilities: [
      'discovery',
      'monitoring',
      'firewall_rules',
      'vpn',
      'dhcp'
    ],
    supported_models: [
      'pfSense CE',
      'pfSense Plus'
    ],
    version: '1.0.0'
  },
  {
    id: 'mikrotik_routeros',
    name: 'MikroTik RouterOS',
    vendor: 'mikrotik',
    adapter_type: 'mikrotik',
    device_types: [
      'router',
      'switch',
      'access_point'
    ],
    description: 'MikroTik RouterOS adapter via REST API.',
    capabilities: [
      'discovery',
      'monitoring',
      'configuration',
      'firmware'
    ],
    supported_models: [
      'RB series',
      'CCR series',
      'CRS series',
      'hAP series'
    ],
    version: '1.0.0'
  },
  {
    id: 'unifi_network',
    name: 'Ubiquiti UniFi Network',
    vendor: 'ubiquiti',
    adapter_type: 'unifi',
    device_types: [
      'unifi_controller',
      'access_point',
      'switch',
      'gateway'
    ],
    description: 'UniFi Network application adapter. Discovers APs, switches, gateways and clients.',
    capabilities: [
      'discovery',
      'monitoring',
      'clients',
      'configuration'
    ],
    supported_models: [
      'UniFi Network Application',
      'UniFi OS consoles'
    ],
    version: '2.0.0-beta'
  },
  {
    id: 'unifi_protect',
    name: 'UniFi Protect',
    vendor: 'ubiquiti',
    adapter_type: 'unifi_protect',
    device_types: [
      'camera',
      'nvr'
    ],
    description: 'UniFi Protect adapter. Cameras and their streams through the Protect console.',
    capabilities: [
      'discovery',
      'monitoring',
      'streams'
    ],
    supported_models: [
      'UniFi Protect'
    ],
    version: '1.0.0-beta'
  },
  {
    id: 'openwrt_ubus',
    name: 'OpenWrt Router',
    vendor: 'openwrt',
    adapter_type: 'openwrt',
    device_types: [
      'router',
      'access_point',
      'gateway'
    ],
    description: 'OpenWrt adapter over rpcd/ubus: interfaces, firewall, DHCP, WireGuard.',
    capabilities: [
      'discovery',
      'monitoring',
      'configuration',
      'firewall_rules',
      'dhcp',
      'vpn'
    ],
    supported_models: [
      'OpenWrt with rpcd'
    ],
    version: '1.0.0'
  },
  {
    id: 'freepbx',
    name: 'FreePBX / Asterisk',
    vendor: 'sangoma',
    adapter_type: 'freepbx',
    device_types: [
      'pbx'
    ],
    description: 'FreePBX adapter: extensions, trunks and calls.',
    capabilities: [
      'discovery',
      'monitoring',
      'configuration'
    ],
    supported_models: [
      'FreePBX',
      'Asterisk'
    ],
    version: '1.0.0'
  },
  {
    id: 'grandstream_gxp',
    name: 'Grandstream IP Phones',
    vendor: 'grandstream',
    adapter_type: 'grandstream',
    device_types: [
      'voip_phone'
    ],
    description: 'Grandstream IP phone adapter over the phone\'s web API.',
    capabilities: [
      'discovery',
      'monitoring',
      'configuration'
    ],
    supported_models: [
      'GXP series'
    ],
    version: '1.0.0'
  },
  {
    id: 'proxmox_ve',
    name: 'Proxmox VE',
    vendor: 'proxmox',
    adapter_type: 'proxmox',
    device_types: [
      'hypervisor',
      'server'
    ],
    description: 'Proxmox VE adapter: nodes, virtual machines and containers.',
    capabilities: [
      'discovery',
      'monitoring'
    ],
    supported_models: [
      'Proxmox VE'
    ],
    version: '1.0.0'
  },
  {
    id: 'onvif_camera',
    name: 'ONVIF Camera',
    vendor: 'onvif',
    adapter_type: 'onvif',
    device_types: [
      'camera',
      'nvr'
    ],
    description: 'Generic ONVIF adapter for cameras without a vendor adapter.',
    capabilities: [
      'discovery',
      'monitoring',
      'streams'
    ],
    supported_models: [
      'ONVIF Profile S devices'
    ],
    version: '1.0.0'
  },
  {
    id: 'truenas',
    name: 'TrueNAS Storage',
    vendor: 'ixsystems',
    adapter_type: 'truenas',
    device_types: [
      'storage',
      'server'
    ],
    description: 'TrueNAS adapter: pools, datasets, shares and replication.',
    capabilities: [
      'discovery',
      'monitoring',
      'configuration'
    ],
    supported_models: [
      'TrueNAS'
    ],
    version: '1.0.0'
  },
  {
    id: 'generic',
    name: 'Generic Tracked Device',
    vendor: 'generic',
    adapter_type: 'generic',
    device_types: [
      'other',
      'iot_device',
      'voip_phone',
      'switch',
      'router',
      'camera'
    ],
    description: 'Inventory-only tracking. No management plane.',
    capabilities: [
      'inventory'
    ],
    supported_models: [
      '*'
    ]
  }
];

/**
 * GET /discovery/drivers as the API builds it: each driver's read and write maturity comes from the project's record
 * (maturity.py, copied to adapterMaturity.json), never typed here. Hand-typed grades had drifted: OPNsense, MikroTik
 * and Proxmox writes said mock-tested and pfSense and OpenWrt experimental after the record moved them to partial
 * (2026-12-07).
 */
export const demoDrivers: S['DriverDetailsSchema'][] = driverRows.map((driver) => {
  const record = demoAdapterMaturity[driver.adapter_type];
  return record ? { ...driver, read_maturity: record.maturity, write_maturity: record.write_maturity } : driver;
});

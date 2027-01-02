// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's alert rules and alerts are ones a real install can have. Four rules counted events that FreeSDN never
 * stores (a failed backup, camera motion, a port's link, a lost extension), so the server would call them rules that
 * never fire; the others watched metrics nobody records; and an access point was "unreachable" that the device list
 * showed as answering.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { InternalAxiosRequestConfig } from 'axios';
import { expect, it } from 'vitest';
import { demoAxiosAdapter } from '../mockApi';

const read = (p: string) => readFileSync(resolve(process.cwd(), '../backend/app', p), 'utf8').replace(/\r\n/g, '\n');
async function get(url: string, params?: Record<string, unknown>) {
  const res = await demoAxiosAdapter({ method: 'get', url, params, headers: {} } as unknown as InternalAxiosRequestConfig);
  return res.data;
}

type Rule = { id: string; name: string; rule_type: string; severity: string; status: string; conditions: Record<string, string | number> };
type Alert = { rule_id: string; title: string; message: string; status: string; severity: string; device_id: string | null; site_id: string; details: Record<string, string | number> };
const rules = async (): Promise<Rule[]> => (await get('/alert-rules/rules')).rules;
const alerts = async (): Promise<Alert[]> => (await get('/alert-rules/alerts')).alerts;

it('has rules only on metrics FreeSDN records and events it stores', async () => {
  const collector = read('tasks/analytics.py');
  const recorded = new Set([...collector.matchAll(/"(device\.[a-z_]+)"/g)].map((m) => m[1]));
  expect(recorded.size).toBeGreaterThanOrEqual(6);
  const cameraTypes = read('modules/cameras/event_types.py');
  const stored = ['device.status.changed', .../PUSH_ALERT_TYPES[^{]*\{([^}]+)\}/.exec(cameraTypes)![1].split(',').map((n) => n.trim()).filter(Boolean)
    .map((n) => `camera.alert.${new RegExp(`^${n} = "([a-z_]+)"`, 'm').exec(cameraTypes)![1]}`)];
  expect(stored).toHaveLength(5);
  const all = await rules();
  expect(new Set(all.map((r) => r.rule_type))).toEqual(new Set(['threshold', 'pattern', 'anomaly']));
  for (const rule of all) {
    if (rule.rule_type === 'pattern') expect(stored, rule.name).toContain(rule.conditions.event_type);
    else expect([...recorded], rule.name).toContain(rule.conditions.metric);
  }
});

it('words an alert as the server does, with a value that breaks its rule', async () => {
  const service = read('services/alert_rules.py');
  expect(service).toContain('title=f"[{rule.severity.upper()}] {rule.name}"');
  // The metrics by the server's own names and units; the reading of a device's state is a sentence without a limit.
  const words = new Map([.../_METRIC_WORDS = \{([^}]+)\}/.exec(service)![1].matchAll(/"(device\.[a-z_]+)": \("([^"]+)", "([^"]*)"\)/g)]
    .map(([, metric, name, unit]) => [metric, { name, unit }]));
  expect(words.size).toBe(5);
  expect(service).toContain('return "The device is online" if value else "The device is offline"');
  expect(service).toContain('return f"{said} (threshold: {operator} {threshold}{unit})"');
  expect(service).toContain(`f"{count} events matching '{event_type}' (threshold: {min_count})"`);
  // The name of the device comes first, or the site's for a rule that counts events.
  expect(service).toContain('return ": ".join([*names.values(), message])');
  const byId = new Map((await rules()).map((r) => [r.id, r]));
  const nameOf = new Map([...(await get('/devices', { per_page: 500, page_size: 500 })).items, ...(await get('/sites', { per_page: 500, page_size: 500 })).items]
    .map((x: { id: string; name: string }) => [x.id, x.name]));
  const shown = await alerts();
  expect(shown.length).toBeGreaterThan(9);
  for (const a of shown) {
    const rule = byId.get(a.rule_id)!;
    expect(a.title).toBe(`[${rule.severity.toUpperCase()}] ${rule.name}`);
    expect(a.severity, a.title).toBe(rule.severity);
    const name = nameOf.get(a.device_id ?? a.site_id);
    expect(name, a.title).toBeTruthy();
    expect(a.details[a.device_id ? 'device' : 'site'], a.title).toBe(name);
    if (rule.rule_type === 'pattern') {
      const { event_type, min_count } = rule.conditions;
      expect(a.message).toBe(`${name}: ${a.details.event_count} events matching '${event_type}' (threshold: ${min_count})`);
      expect(Number(a.details.event_count), a.title).toBeGreaterThanOrEqual(Number(min_count));
    } else {
      const { metric, operator, value } = rule.conditions;
      const word = words.get(String(metric));
      expect(a.message).toBe(metric === 'device.status' ? `${name}: The device is offline`
        : `${name}: ${word!.name} is ${a.details.value}${word!.unit} (threshold: ${operator} ${value}${word!.unit})`);
      expect(operator === '<' ? Number(a.details.value) < Number(value) : Number(a.details.value) > Number(value), a.message).toBe(true);
    }
  }
});

it('shows an open alert once on the dashboard, which reads two lists', async () => {
  expect(await get('/analytics/alerts', { status: 'active' })).toEqual([]);
  expect((await get('/alert-rules/alerts', { status: 'firing' })).alerts).toHaveLength((await get('/analytics/dashboard/summary')).active_alerts);
});

it('says of a device what the device list says, as long as the alert is open', async () => {
  const devices = new Map((await get('/devices', { per_page: 500, page_size: 500 })).items.map((d: { id: string }) => [d.id, d])) as Map<string, Record<string, unknown>>;
  const open = (await alerts()).filter((a) => a.status === 'firing' && a.device_id);
  expect(open.length).toBeGreaterThan(2);
  for (const a of open) {
    const device = devices.get(a.device_id!)!;
    expect(device, a.device_id!).toBeDefined();
    expect(device.site_id, a.title).toBe(a.site_id);
    if (a.details.metric === 'device.status') expect(device.status, a.title).toBe('offline');
    if (a.details.metric === 'device.memory_usage') expect(device.memory_usage_percent, a.title).toBe(a.details.value);
    if (a.details.metric === 'device.temperature') expect(device.temperature, a.title).toBe(a.details.value);
  }
});

it('puts the texts of the open alerts under the bell', async () => {
  const bell: { title: string; body: string; category: string }[] = (await get('/notifications/in-app', { page_size: 50 })).items;
  const open = (await alerts()).filter((a) => a.status === 'firing').map((a) => `${a.title} ${a.message}`);
  const said = bell.filter((n) => n.category === 'alert').map((n) => `${n.title} ${n.body}`);
  expect(said.length).toBeGreaterThan(2);
  for (const line of said) expect(open).toContain(line);
});

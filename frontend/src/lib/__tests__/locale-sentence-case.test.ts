// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * English UI text is in sentence case (project decision, 2026-12-06): "Add gateway", "Last seen", "API key". Only page
 * titles, the sidebar's page names and product names keep their capitals ("Firewall Gateways", "Agent Releases",
 * "Celery Beat"). The labels were split almost evenly, sometimes on one page ("All Sites" beside "All statuses"), and
 * 3,023 strings were converted in one pass.
 *
 * This counts the strings that still look Title Case: two to six words, every word capitalized apart from short
 * joining words, and at least one ordinary word (initial capital only) that sentence case would lower. Those left are
 * page titles, nav names and names. The ceiling only goes down: a new label is written in sentence case, and a new
 * page title raises it here on purpose.
 */
import { describe, expect, it } from 'vitest';

const bundles = import.meta.glob('/public/locales/en/*.json', { import: 'default', eager: true }) as Record<string, unknown>;

const SMALL = new Set('a an the and or nor but of to in on for by with at from per vs via as is into onto over off up out if than'.split(' '));
// Capitalized words that are names, not ordinary words.
const NAMES = new Set(`FreeSDN Proxmox Omada Hikvision Grandstream Tailscale Celery Valkey Redis Docker Linux Windows Ubuntu Debian
Android Google Microsoft Azure Okta GitHub Slack Discord Teams Telegram Pushover Gotify Ollama Anthropic Claude Gemini Mistral
Cloudflare Suricata Unbound Grafana Prometheus Zabbix Ethernet Internet English Spanish Chinese Monday Tuesday Wednesday
Thursday Friday Saturday Sunday Brain Limb Limbs Beat Monit Telegraf Mongo Mailgun Brevo Postmark Resend Enterprise Personal
Pacific East West Japan Australia Tokyo Sydney Morgan Doe Acme Corporation York Street Main`.split(/\s+/));

const ORDINARY = /^[A-Z][a-z]+$/;
// Page titles and the sidebar's page names (common:nav) on 2026-12-06. Lower it when one goes.
const CEILING = 132;

function looksTitleCase(s: string): boolean {
  if (/\{\{|<|→|^e\.g|^go to /i.test(s) || (s.match(/,/g) ?? []).length >= 2) return false;
  const words = s.match(/[A-Za-z][A-Za-z'-]*/g) ?? [];
  if (words.length < 2 || words.length > 6) return false;
  const rest = words.slice(1).filter((w) => !SMALL.has(w.toLowerCase()));
  if (rest.some((w) => /^[a-z]/.test(w))) return false;
  return rest.some((w) => ORDINARY.test(w) && !NAMES.has(w));
}

function strings(node: unknown, out: string[] = []): string[] {
  if (typeof node === 'string') out.push(node);
  else if (node && typeof node === 'object') Object.values(node).forEach((v) => strings(v, out));
  return out;
}

describe('English UI text is in sentence case', () => {
  it('only page titles, page names and names stay in Title Case', () => {
    const titleCase = Object.values(bundles).flatMap((b) => strings(b)).filter(looksTitleCase);
    expect(titleCase.length).toBeLessThanOrEqual(CEILING);
  });
});

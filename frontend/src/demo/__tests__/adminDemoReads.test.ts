// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Opening any AI conversation in the demo crashed the page: only the list was answered, and the page reads
 * `total_tokens` from the conversation. A user's site grants were answered with the organization. The integration templates offered types an integration cannot serve.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '../mockApi';
import { integrationTemplates, integrationTypes } from '../adminFixtures';

async function get(url: string, params?: Record<string, unknown>) {
  const res = await demoAxiosAdapter({ method: 'get', url, params, headers: {} } as unknown as InternalAxiosRequestConfig);
  return res.data;
}

describe('demo reads of the administration pages', () => {
  it('answers every AI conversation of the list with its messages', async () => {
    const list = await get('/ai/conversations');
    expect(list.length).toBeGreaterThan(0);
    for (const conversation of list) {
      const { messages, ...summary } = await get(`/ai/conversations/${conversation.id}`);
      expect(summary).toEqual(conversation);
      expect(messages).toHaveLength(conversation.message_count);
      expect(messages[0].role).toBe('user');
    }
  });

  it('the audit filter finds both names an action is recorded under', async () => {
    const both = await get('/audit/logs', { actions: ['update', 'user.update'] });
    expect(both.items.map((l: { action: string }) => l.action)).toContain('user.update');
    const logins = await get('/audit/logs', { actions: ['login'] });
    expect(logins.items.every((l: { action: string }) => l.action.includes('login'))).toBe(true);
  });

  it('a delivery that arrived reads "delivered", the word the server uses', async () => {
    const [hook] = (await get('/webhooks')).items;
    const { items } = await get(`/webhooks/${hook.id}/deliveries`);
    expect(['delivered', 'failed', 'pending', 'retrying']).toEqual(
      expect.arrayContaining([...new Set(items.map((d: { status: string }) => d.status))]));
  });

  it("answers a user's site grants as a list, and only those of that user", async () => {
    const org = (await get('/organizations')).items[0].id;
    const { items: sites } = await get('/sites');
    const { items: users } = await get('/users');
    let granted = 0;
    for (const user of users) {
      const grants = await get(`/organizations/${org}/site-access`, { user_id: user.id });
      expect(Array.isArray(grants)).toBe(true);
      for (const grant of grants) {
        expect(grant.user_id).toBe(user.id);
        expect(sites.map((s: { id: string }) => s.id)).toContain(grant.site_id);
      }
      granted += grants.length;
    }
    expect(granted).toBeGreaterThan(0);
  });

  it('offers no template of a type an integration cannot serve', () => {
    for (const template of integrationTemplates) {
      const type = integrationTypes.find((x) => x.id === template.integration_type);
      expect(type?.requires_plugin ?? type?.use_instead, template.id).toBeUndefined();
    }
  });
});

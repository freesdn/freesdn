// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils/render';

const provider = {
  id: 'p1', name: 'Branch directory', slug: 'branch-ldap', description: null, protocol: 'ldap', status: 'testing',
  organization_id: 'o1', display_order: 1, jit_provisioning: false, default_role: 'viewer', icon_url: null,
  ldap_url: 'ldaps://ldap.example.test:636', ldap_base_dn: 'dc=example,dc=test', ldap_bind_dn: 'cn=bind,dc=example,dc=test',
  ldap_user_search_filter: '(uid={username})', ldap_group_search_filter: null, ldap_use_tls: true,
  oidc_client_id: null, oidc_discovery_url: null, oidc_issuer: null, oidc_scopes: null,
  saml_entity_id: null, saml_name_id_format: null, saml_slo_url: null, saml_sso_url: null,
  attribute_mapping: {}, role_mapping: {}, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
};

const updateProvider = vi.fn().mockResolvedValue({ data: provider });
vi.mock('@/lib/ssoApi', () => ({
  ssoApi: {
    listProviders: vi.fn().mockResolvedValue({ data: [provider] }),
    updateProvider: (...args: unknown[]) => updateProvider(...args),
    createProvider: vi.fn(),
    deleteProvider: vi.fn(),
    testProvider: vi.fn(),
  },
}));

const { default: SSOSettingsPage } = await import('../SSOSettingsPage');

describe('SSO provider under test', () => {
  it('shows Testing, not Disabled, and keeps that status when edited and saved', async () => {
    renderWithProviders(<SSOSettingsPage embedded />);
    expect(await screen.findByText('Testing')).toBeInTheDocument();
    expect(screen.queryByText('Disabled')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTitle('Edit'));
    fireEvent.click(await screen.findByRole('button', { name: 'Update provider' }));
    await waitFor(() => expect(updateProvider).toHaveBeenCalled());
    // Not sent: the server keeps what is not sent.
    expect(updateProvider.mock.calls[0][1]).not.toHaveProperty('status');
  });
});

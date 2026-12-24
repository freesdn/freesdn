// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SSO providers: the form sends what the server stores, and nothing it drops;
 * a failed load is not an empty list.
 */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import SSOSettingsPage from '@/pages/settings/SSOSettingsPage';
import { ssoApi } from '@/lib/ssoApi';
import { useAuthStore, type User } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/ssoApi', () => ({
  ssoApi: { listProviders: vi.fn(), updateProvider: vi.fn(), createProvider: vi.fn(), deleteProvider: vi.fn(), testProvider: vi.fn() },
}));
const api = ssoApi as unknown as Record<'listProviders' | 'updateProvider' | 'createProvider', Mock>;

const provider = (over: Record<string, unknown>) => ({
  id: 'p1', name: 'Branch', slug: 'branch', protocol: 'ldap', status: 'active', organization_id: 'o1', display_order: 1,
  jit_provisioning: false, default_role: 'viewer', ldap_url: 'ldaps://ldap.example.test:636', ldap_base_dn: 'dc=example,dc=test',
  ldap_bind_dn: 'cn=bind,dc=example,dc=test', ldap_user_search_filter: null, ldap_use_tls: true, oidc_client_id: null,
  oidc_discovery_url: null, oidc_issuer: null, oidc_scopes: null, ...over,
});

beforeEach(() => {
  Object.values(api).forEach((mock) => mock.mockReset().mockResolvedValue({ data: {} }));
  api.listProviders.mockResolvedValue({ data: [] });
  useAuthStore.setState({ user: { id: 'u', organization_id: 'o1' } as unknown as User });
});

const edit = async (over: Record<string, unknown>) => {
  api.listProviders.mockResolvedValue({ data: [provider(over)] });
  const user = userEvent.setup();
  renderWithProviders(<SSOSettingsPage embedded />);
  await user.click(await screen.findByRole('button', { name: 'Edit' }));
  return user;
};
const save = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(screen.getByRole('button', { name: 'Update provider' }));
  await waitFor(() => expect(api.updateProvider).toHaveBeenCalled());
  return api.updateProvider.mock.calls[0][1];
};

describe('SSO provider form: OIDC', () => {
  const oidc = { protocol: 'oidc', oidc_client_id: 'c', oidc_issuer: 'https://idp.example.test', oidc_scopes: 'openid' };

  it('offers the discovery URL, the one address the server stores, and sends it', async () => {
    const user = await edit(oidc);
    expect(screen.queryByLabelText(/authorization endpoint|token endpoint|userinfo endpoint/i)).not.toBeInTheDocument();
    await fillIn(user, screen.getByLabelText(/discovery url/i), 'https://idp.example.test/custom/openid-configuration');
    expect(await save(user)).toMatchObject({ oidc_discovery_url: 'https://idp.example.test/custom/openid-configuration' });
  });

  it('shows the stored one, and clears it with null', async () => {
    const user = await edit({ ...oidc, oidc_discovery_url: 'https://idp.example.test/x' });
    const field = screen.getByLabelText(/discovery url/i);
    expect(field).toHaveValue('https://idp.example.test/x');
    await user.clear(field);
    expect(await save(user)).toMatchObject({ oidc_discovery_url: null });
  });

  it('does not offer to change the slug, which the server ignores', async () => {
    await edit(oidc);
    expect(screen.getByLabelText(/slug/i)).toBeDisabled();
  });
});

describe('SSO provider form: an emptied field', () => {
  it('takes the logout address of a SAML provider away', async () => {
    const user = await edit({ protocol: 'saml', saml_entity_id: 'urn:idp', saml_sso_url: 'https://idp.example.test/sso', saml_slo_url: 'https://idp.example.test/slo' });
    const field = screen.getByLabelText(/SLO/);
    expect(field).toHaveValue('https://idp.example.test/slo');
    await user.clear(field);
    expect(await save(user)).toMatchObject({ saml_slo_url: null });
  });

  it('goes back to the default scopes of an OIDC provider', async () => {
    const user = await edit({ protocol: 'oidc', oidc_client_id: 'c', oidc_issuer: 'https://idp.example.test', oidc_scopes: 'openid groups' });
    await user.clear(screen.getByLabelText(/scopes/i));
    expect(await save(user)).toMatchObject({ oidc_scopes: null });
  });
});

describe('SSO provider form: LDAP user filter', () => {
  it('starts a new provider with the filter the server uses', async () => {
    const user = userEvent.setup();
    renderWithProviders(<SSOSettingsPage embedded />);
    await user.click(await screen.findByRole('button', { name: 'Add provider' }));
    await user.click(screen.getByRole('combobox', { name: /protocol/i }));
    await user.click(await screen.findByRole('option', { name: /ldap/i }));
    expect(screen.getByLabelText(/user filter/i)).toHaveValue('(&(objectClass=user)(sAMAccountName={username}))');
  });

  it('writes nothing over a provider without a stored filter', async () => {
    const user = await edit({});
    expect(screen.getByLabelText(/user filter/i)).toHaveValue('');
    expect((await save(user)).ldap_user_search_filter).toBeUndefined();
  });

  it('keeps a stored filter, and goes back to the default when it is cleared', async () => {
    const user = await edit({ ldap_user_search_filter: '(uid={username})' });
    const field = screen.getByLabelText(/user filter/i);
    expect(field).toHaveValue('(uid={username})');
    await user.clear(field);
    expect(await save(user)).toMatchObject({ ldap_user_search_filter: null });
  });

  it.each(['(uid={{username}})', '(objectClass=user)'])('does not save %s, which finds nobody or the wrong one', async (filter) => {
    await edit({ ldap_user_search_filter: filter });
    expect(screen.getByRole('alert')).toHaveTextContent('{username}');
    expect(screen.getByRole('button', { name: 'Update provider' })).toBeDisabled();
  });
});

describe('SSO provider list', () => {
  it('shows a failed load as a failure, not as an empty list, and recovers', async () => {
    api.listProviders.mockRejectedValueOnce({ response: { status: 503, data: {} } });
    const user = userEvent.setup();
    renderWithProviders(<SSOSettingsPage embedded />);
    const alert = await screen.findByRole('alert');
    expect(screen.queryByText(/no sso providers configured/i)).not.toBeInTheDocument();
    api.listProviders.mockResolvedValue({ data: [provider({})] });
    await user.click(screen.getByRole('button', { name: /retry|try again/i }));
    expect(await screen.findByText('Branch')).toBeInTheDocument();
    expect(alert).not.toBeInTheDocument();
  });
});

describe('SSO provider form: LDAP certificate', () => {
  it.each([
    ['ldaps://ldap.example.test:636', /certificate of the directory server is not checked/],
    ['ldap://ldap.example.test', /not encrypted/],
    ['ldap.example.test', /not encrypted/],
  ])('says what %s without SSL/TLS gives away', async (ldap_url, warning) => {
    const user = await edit({ ldap_url, ldap_use_tls: false, ldap_user_search_filter: '(uid={username})' });
    expect(screen.getByRole('alert')).toHaveTextContent(warning);
    expect(screen.queryByLabelText(/CA certificate/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('switch', { name: /check the certificate/i }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByLabelText(/CA certificate/)).toBeInTheDocument();
  });

  it('sends a CA certificate only when one is entered', async () => {
    const user = await edit({});
    expect(screen.getByText(/leave the field empty to keep it/)).toBeInTheDocument();
    expect(await save(user)).not.toHaveProperty('ldap_tls_ca_cert');
  });

  it('sends the one that is entered', async () => {
    const user = await edit({});
    await fillIn(user, screen.getByLabelText(/CA certificate/), '-----BEGIN CERTIFICATE-----');
    expect(await save(user)).toMatchObject({ ldap_tls_ca_cert: '-----BEGIN CERTIFICATE-----', ldap_use_tls: true });
  });
});

describe('SSO provider form: the role a new account gets', () => {
  const as = (role: string) => useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', role } as unknown as User });
  const choices = async (user: ReturnType<typeof userEvent.setup>) => {
    await user.click(screen.getByRole('combobox', { name: /default role/i }));
    return (await screen.findAllByRole('option')).map((option) => option.textContent);
  };

  it('offers an organization admin only roles below their own, which is what the server takes', async () => {
    as('org_admin');
    const user = await edit({ jit_provisioning: true });
    expect(await choices(user)).toEqual(['Viewer', 'Operator', 'Site admin']);
    await user.click(screen.getByRole('option', { name: 'Site admin' }));
    expect(screen.getByText(/or of every site if none is granted/)).toBeInTheDocument();
    expect(await save(user)).toMatchObject({ default_role: 'site_admin' });
  });

  it('offers a super admin the organization admin too', async () => {
    as('super_admin');
    expect(await choices(await edit({}))).toEqual(['Viewer', 'Operator', 'Site admin', 'Org admin']);
  });

  it('shows a higher role set by someone else, and does not send it along with another change', async () => {
    as('org_admin');
    const user = await edit({ default_role: 'org_admin' });
    expect(screen.getByRole('combobox', { name: /default role/i })).toHaveTextContent('Org admin');
    expect(await save(user)).not.toHaveProperty('default_role');
  });
});

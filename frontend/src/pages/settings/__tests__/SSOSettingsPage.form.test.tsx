// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SSO providers: the form sends what the server stores, and nothing it drops;
 * a failed load is not an empty list.
 */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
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
const api = ssoApi as unknown as Record<'listProviders' | 'updateProvider' | 'createProvider' | 'deleteProvider' | 'testProvider', Mock>;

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
  await user.click(await screen.findByRole('button', { name: 'Edit Branch' }));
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
    const certificate = '-----BEGIN CERTIFICATE-----MIIB-----END CERTIFICATE-----';
    await fillIn(user, screen.getByLabelText(/CA certificate/), certificate);
    expect(await save(user)).toEqual({ ldap_tls_ca_cert: certificate });
  });
});

// Both boxes stored a private key as the certificate, and the sign-in failed later with a message of the TLS library.
describe('SSO provider form: a private key in the box for a certificate', () => {
  const pem = (name: string) => `-----BEGIN ${name}-----\n${'QUJD'.repeat(16)}\n-----END ${name}-----`;
  it.each([
    ['SAML', { protocol: 'saml', saml_entity_id: 'urn:idp', saml_sso_url: 'https://idp.example.test/sso' }, /IdP certificate/, 'QUJD'.repeat(80)],
    ['LDAP', {}, /CA certificate/, pem('CERTIFICATE')],
  ])('%s', async (_name, stored, label, right) => {
    await edit(stored);
    const box = screen.getByLabelText(label);
    fireEvent.change(box, { target: { value: pem('PRIVATE KEY') } });
    expect(screen.getByText(/holds a private key/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /update provider/i })).toBeDisabled();
    fireEvent.change(box, { target: { value: right } });
    expect(screen.queryByText(/holds a private key|no certificate/)).toBeNull();
    expect(screen.getByRole('button', { name: /update provider/i })).toBeEnabled();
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

describe('SSO provider form: groups, attributes and extra settings', () => {
  const oidc = { protocol: 'oidc', oidc_client_id: 'c', oidc_issuer: 'https://idp.example.test', oidc_scopes: 'openid' };
  const as = (role: string) => useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', role } as unknown as User });

  it('gives a role to a group, sends the whole map, and takes one away', async () => {
    as('org_admin');
    const user = await edit({ ...oidc, role_mapping: { viewer: 'everybody' } });
    expect(screen.queryByLabelText('Group for Org admin')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Group for Viewer')).toHaveValue('everybody');
    await fillIn(user, screen.getByLabelText('Group for Operator'), 'netops');
    await user.clear(screen.getByLabelText('Group for Viewer'));
    expect((await save(user)).role_mapping).toEqual({ operator: 'netops' });
  });

  it('sends none of them when nothing changed', async () => {
    as('org_admin');
    const user = await edit({ ...oidc, role_mapping: { viewer: 'everybody' }, attribute_mapping: { email: 'mail', phone: 'tel' }, extra_settings: { allowed_redirect_uris: ['https://b.example.test/auth/sso/callback'], trust_idp_mfa: true } });
    const sent = await save(user);
    expect(sent).not.toHaveProperty('role_mapping');
    expect(sent).not.toHaveProperty('attribute_mapping');
    expect(sent).not.toHaveProperty('extra_settings');
  });

  it('does not let the map be changed when it gives a role that is not below the own one', async () => {
    as('org_admin');
    await edit({ ...oidc, role_mapping: { org_admin: 'chiefs' } });
    expect(screen.getByLabelText('Group for Org admin')).toBeDisabled();
    expect(screen.getByLabelText('Group for Operator')).toBeDisabled();
    expect(screen.getByText(/only a higher role can change it/)).toBeInTheDocument();
  });

  it('keeps an attribute the form does not know', async () => {
    const user = await edit({ ...oidc, attribute_mapping: { email: 'mail', phone: 'tel' } });
    await fillIn(user, screen.getByLabelText('Username from'), 'login');
    expect((await save(user)).attribute_mapping).toEqual({ email: 'mail', phone: 'tel', username: 'login' });
  });

  it('shows the names of a directory once LDAP is chosen for a new provider', async () => {
    const user = userEvent.setup();
    renderWithProviders(<SSOSettingsPage embedded />);
    await user.click(await screen.findByRole('button', { name: 'Add provider' }));
    expect(screen.getByLabelText('Username from')).toHaveValue('preferred_username');
    await user.click(screen.getByRole('combobox', { name: /protocol/i }));
    await user.click(await screen.findByRole('option', { name: /ldap/i }));
    expect(screen.getByLabelText('Email address from')).toHaveValue('mail');
    expect(screen.queryByLabelText('Trust the MFA of the provider')).not.toBeInTheDocument();
  });

  it('refuses a group filter that finds the same groups for everybody, and sends a right one', async () => {
    const user = await edit({});
    const field = screen.getByLabelText(/group filter/i);
    await fillIn(user, field, '(objectClass=groupOfNames)');
    expect(screen.getByText(/finds the same groups for everybody/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Update provider' })).toBeDisabled();
    await user.clear(field);
    await fillIn(user, field, '(member={user_dn})');
    expect(await save(user)).toMatchObject({ ldap_group_search_filter: '(member={user_dn})' });
  });

  it('changes the allowed addresses and keeps what else is stored there', async () => {
    const user = await edit({ ...oidc, extra_settings: { allowed_redirect_uris: [], trust_idp_mfa: false, other: 1 } });
    const field = screen.getByLabelText(/more addresses/i);
    await fillIn(user, field, 'freesdn.example.test');
    expect(screen.getByRole('button', { name: 'Update provider' })).toBeDisabled();
    await user.clear(field);
    await fillIn(user, field, 'https://b.example.test/auth/sso/callback');
    await user.click(screen.getByRole('switch', { name: 'Trust the MFA of the provider' }));
    expect(screen.getByRole('alert')).toHaveTextContent(/without its code/);
    expect((await save(user)).extra_settings).toEqual({ allowed_redirect_uris: ['https://b.example.test/auth/sso/callback'], trust_idp_mfa: true, other: 1 });
  });

  it('does not offer them while the server does not say what is stored', async () => {
    await edit(oidc);
    expect(screen.queryByLabelText(/more addresses/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Trust the MFA of the provider')).not.toBeInTheDocument();
  });
});

describe('SSO provider form: only what changed', () => {
  // The server refuses an organization admin every sign-in setting of a provider that a person at or above their role
  // uses, also one that is sent unchanged; the name alone it takes.
  const oidc = { protocol: 'oidc', oidc_client_id: 'c', oidc_issuer: 'https://idp.example.test', oidc_scopes: 'openid', oidc_discovery_url: null };
  const refusal = { response: { status: 403, data: { detail: 'Only a super administrator can change how this provider signs accounts in' } } };

  it.each([['OIDC', oidc], ['LDAP', {}], ['SAML', { protocol: 'saml', saml_entity_id: 'urn:idp', saml_sso_url: 'https://idp.example.test/sso', saml_slo_url: null }]])(
    'sends a new name of an %s provider alone', async (_label, over) => {
      const user = await edit(over);
      await fillIn(user, screen.getByRole('textbox', { name: 'Provider name' }), ' HQ');
      expect(await save(user)).toEqual({ name: 'Branch HQ' });
    });

  it('sends the status and the switch for new accounts once they change', async () => {
    const user = await edit(oidc);
    await user.click(screen.getByRole('switch', { name: 'Enabled' }));
    expect(await save(user)).toEqual({ status: 'inactive' });
  });

  it('says beside the button why nothing was saved, and forgets it when the form is left', async () => {
    const user = await edit(oidc);
    api.updateProvider.mockRejectedValue(refusal);
    await save(user);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/only a super administrator can change/i);
    // Below the last field, not above the first: the button is two phone screens below the title.
    expect(screen.getByLabelText('Username from').compareDocumentPosition(alert)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
    expect(screen.queryByText(/only a super administrator can change/i)).not.toBeInTheDocument();
  });
});

describe('SSO provider list: the connection test', () => {
  const message = 'OIDC discovery successful. The client ID and the client secret are checked only when somebody signs in.';
  const run = async () => {
    api.listProviders.mockResolvedValue({ data: [provider({})] });
    api.testProvider.mockResolvedValue({ data: { success: true, message } });
    const user = userEvent.setup();
    renderWithProviders(<SSOSettingsPage embedded />);
    await user.click(await screen.findByRole('button', { name: 'Test the connection to Branch' }));
    return user;
  };

  it('shows the result outside the table, whose cells do not wrap, with the name of the provider', async () => {
    await run();
    expect(await screen.findByRole('status')).toHaveTextContent(`Branch: ${message}`);
    expect(within(screen.getByRole('table')).queryByText(message)).not.toBeInTheDocument();
  });

  it('forgets the result once the provider is changed: it was about the old settings', async () => {
    const user = await run();
    await screen.findByText(new RegExp(message));
    await user.click(screen.getByRole('button', { name: 'Edit Branch' }));
    await fillIn(user, screen.getByLabelText(/base dn/i), 'dc=other,dc=test');
    await save(user);
    expect(await screen.findByRole('table')).toBeInTheDocument();
    expect(screen.queryByText(new RegExp(message))).not.toBeInTheDocument();
  });
});

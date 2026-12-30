// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * UserProfile — the profile-save path and the MFA disable path.
 *
 * `PATCH /auth/me` is validated by ProfileUpdateRequest, which declares
 * full_name / username / language. The form PATCHed `{first_name, last_name}`;
 * pydantic drops unknown keys instead of rejecting them, so the handler
 * committed an empty update, answered 200, and the UI said "Profile updated
 * successfully" while nothing had been written. core.users has no first_name
 * column at all — the auth store splits `full_name` for display.
 *
 * `POST /auth/mfa/disable` takes a REQUIRED `password` body field (step-up
 * re-auth before the account's security floor is lowered). This component is
 * the only caller of /auth/mfa/* anywhere in the frontend, and it posted with
 * no second argument — so axios sent an empty body, FastAPI rejected it at
 * request validation with a 422, and the handler (password check, secret and
 * backup-code clearing, token_version bump) never ran. The user saw a generic
 * "Failed to disable MFA" toast with no field to fill in, and MFA could not be
 * turned off from the product at all.
 *
 * Now that /settings/security mounts this component, that path is reachable,
 * so these tests pin it: the request must carry a password the user typed.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { UserProfile } from '@/components/auth/UserProfile';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

// Whole forms: typing takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const post = vi.fn();
const patch = vi.fn();
const get = vi.fn();
const logout = vi.fn();
const navigate = vi.fn();

vi.mock('react-router-dom', async (original) => ({
  ...(await original<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

vi.mock('@/lib/api', () => ({
  api: {
    post: (...args: unknown[]) => post(...args),
    patch: (...args: unknown[]) => patch(...args),
    get: (...args: unknown[]) => get(...args),
  },
}));

const fetchCurrentUser = vi.fn();

/**
 * Store a user the way the auth store really does: `full_name` is the stored
 * column and first/last are derived from it, so a test that sets the halves
 * without the whole would be pinning a shape production never produces.
 */
function setUser(mfaEnabled: boolean, fullName = 'Op Erator') {
  const [first = '', ...rest] = fullName.split(' ');
  useAuthStore.setState({
    user: {
      id: 'user-1',
      email: 'operator@example.com',
      full_name: fullName,
      first_name: first,
      last_name: rest.join(' '),
      organization_id: 'org-1',
      roles: ['admin'],
      mfa_enabled: mfaEnabled,
    },
    isAuthenticated: true,
    logout,
    fetchCurrentUser,
  } as unknown as Parameters<typeof useAuthStore.setState>[0]);
}

beforeEach(() => {
  post.mockReset();
  post.mockResolvedValue({ data: { message: 'ok' } });
  patch.mockReset();
  patch.mockResolvedValue({ data: { id: 'user-1' } });
  get.mockReset();
  get.mockResolvedValue({ data: { id: 'org-1', name: 'Acme networks' } });
  logout.mockReset();
  logout.mockResolvedValue(undefined);
  navigate.mockReset();
  fetchCurrentUser.mockReset();
  fetchCurrentUser.mockResolvedValue(undefined);
  setUser(true);
});

describe('UserProfile save', () => {
  async function typeName(user: ReturnType<typeof userEvent.setup>, first: string, last: string) {
    const firstField = screen.getByLabelText(/first name/i);
    const lastField = screen.getByLabelText(/last name/i);
    await user.clear(firstField);
    await user.clear(lastField);
    if (first) await user.type(firstField, first);
    if (last) await user.type(lastField, last);
    await user.click(screen.getByRole('button', { name: /save changes/i }));
    await waitFor(() => expect(patch).toHaveBeenCalled());
  }

  it('sends the one field the endpoint stores, and nothing it would drop', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    await typeName(user, 'Ada', 'Lovelace');

    // Exact equality on purpose: `{first_name, last_name}` — the old payload —
    // is silently discarded by ProfileUpdateRequest, so an assertion that only
    // checked full_name was present would still pass on the broken version.
    expect(patch).toHaveBeenCalledWith('/auth/me', { full_name: 'Ada Lovelace' });
  });

  it('does not report success for a save the server rejected', async () => {
    patch.mockRejectedValueOnce({ response: { data: { detail: 'Name too long' } } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    await typeName(user, 'Ada', 'Lovelace');

    expect(await screen.findByText('Name too long')).toBeInTheDocument();
    expect(screen.queryByText('Profile updated successfully')).toBeNull();
  });

  it('clears the stored name when both halves are emptied', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    await typeName(user, '', '');

    // `full_name: ''` is set, so ProfileUpdateRequest's exclude_unset dump
    // carries it and the column is cleared. Sending `undefined` instead would
    // put the field back in the "silently ignored" bucket this fix is about.
    expect(patch).toHaveBeenCalledWith('/auth/me', { full_name: '' });
  });

  it('shows the name the server came back with, not the one that was typed', async () => {
    // The refetch is what makes the success message truthful. Model a server
    // that normalises: the operator's stray spacing is not what gets stored.
    fetchCurrentUser.mockImplementation(async () => setUser(true, 'Ada King Lovelace'));

    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    await typeName(user, 'Ada', 'King  Lovelace');
    expect(patch).toHaveBeenCalledWith('/auth/me', { full_name: 'Ada King  Lovelace' });

    await waitFor(() =>
      expect(screen.getByLabelText(/last name/i)).toHaveValue('King Lovelace')
    );
    expect(screen.getByLabelText(/first name/i)).toHaveValue('Ada');
    expect(await screen.findByText('Profile updated successfully')).toBeInTheDocument();
  });
});

describe('UserProfile MFA disable without a password here (SSO)', () => {
  it('sends a code instead of a password, once the user says so', async () => {
    setUser(true);
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.click(screen.getByRole('button', { name: /disable mfa/i }));
    await user.click(screen.getByRole('button', { name: 'I sign in through SSO and have no password here' }));
    await user.type(screen.getByLabelText('Code from your authenticator app, or a backup code'), 'ab12-cd34 ef');
    await user.click(screen.getAllByRole('button', { name: /disable mfa/i }).slice(-1)[0]);
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/mfa/disable', { code: 'AB12CD34EF' }));
  });

  it('asks for the code at once when the server says that there is no password', async () => {
    setUser(true);
    useAuthStore.setState((s) => ({ user: s.user && { ...s.user, has_local_password: false } }));
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.click(screen.getByRole('button', { name: /disable mfa/i }));
    expect(screen.getByLabelText('Code from your authenticator app, or a backup code')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /through SSO/ })).toBeNull();
  });
});

describe('UserProfile MFA setup', () => {
  const field = () => screen.getByLabelText('Current password', { selector: '#enable_mfa_password' });

  it('sends the password with the first setup, and keeps the form when it is wrong (E1083)', async () => {
    setUser(false);
    post.mockRejectedValueOnce({ response: { status: 403, data: { error: { code: 403, message: 'Password confirmation is required to set up MFA. 2 attempts left.' } } } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.click(screen.getByRole('button', { name: /enable mfa/i }));
    expect(post).not.toHaveBeenCalled();
    await user.type(field(), 'made-up{Enter}');
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/mfa/setup', { password: 'made-up' }));
    expect(await screen.findByText(/2 attempts left/)).toBeInTheDocument();
    expect(field()).toHaveValue('made-up');
    expect(navigate).not.toHaveBeenCalled();
  });

  it('asks nothing of an account without a password here, and shows what the server wants instead', async () => {
    setUser(false);
    useAuthStore.setState((s) => ({ user: s.user && { ...s.user, has_local_password: false } }));
    post.mockRejectedValueOnce({ response: { status: 403, data: { error: { code: 403, message: 'To set up MFA, sign out, sign in again and start the setup within 10 minutes.' } } } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.click(screen.getByRole('button', { name: /enable mfa/i }));
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/mfa/setup', undefined));
    expect(await screen.findByText(/start the setup within 10 minutes/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument();
  });
});

describe('UserProfile password', () => {
  async function change(user: ReturnType<typeof userEvent.setup>, next: string) {
    await user.type(screen.getByLabelText('Current password'), 'made-up-old');
    await user.type(screen.getByLabelText('New password'), next);
    await user.type(screen.getByLabelText('Confirm new password'), next);
    await user.click(screen.getByRole('button', { name: 'Change password' }));
  }

  it('offers no form to an account that has no password here', () => {
    useAuthStore.setState((s) => ({ user: s.user && { ...s.user, has_local_password: false } }));
    renderWithProviders(<UserProfile />);
    expect(screen.getByText(/this account has no password here/i)).toBeInTheDocument();
    expect(screen.queryByLabelText('New password')).toBeNull();
  });

  it('names the rules that a new password does not meet, and sends nothing', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await change(user, 'short');
    expect(screen.getByText('At least 12 characters')).toBeInTheDocument();
    expect(screen.getByText('A special character')).toBeInTheDocument();
    expect(screen.queryByText('Lowercase letter')).toBeNull();
    // Read out with the field, not only drawn below it.
    expect(screen.getByLabelText('New password')).toHaveAccessibleDescription(/At least 12 characters/);
    expect(post).not.toHaveBeenCalled();
  });

  const tooMany = {
    response: { status: 429, data: { error: { code: 429, message: 'Too many wrong passwords. Sign in again.' } } },
  };

  it('leads to sign-in, with the reason, when too many wrong ones have ended the session', async () => {
    post.mockRejectedValueOnce(tooMany);
    get.mockImplementation(async (url: string) => {
      if (url === '/auth/me') throw { response: { status: 401, data: {} } };
      return { data: { id: 'org-1', name: 'Acme networks' } };
    });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await change(user, 'Made-up-text-123');
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith('/login', { replace: true, state: { notice: 'tooManyWrong' } }));
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it('only shows the answer when the session still works: a limit on requests ends nothing', async () => {
    post.mockRejectedValueOnce(tooMany);
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await change(user, 'Made-up-text-123');
    expect(await screen.findByText(/too many wrong passwords/i)).toBeInTheDocument();
    expect(navigate).not.toHaveBeenCalled();
    expect(logout).not.toHaveBeenCalled();
  });
});

describe('UserProfile MFA disable', () => {
  it('sends the password the operator typed', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    await user.click(screen.getByRole('button', { name: /disable mfa/i }));

    const field = await screen.findByLabelText(/current password/i, {
      selector: '#disable_mfa_password',
    });
    await user.type(field, 'hunter2-correct-horse');

    const submit = screen
      .getAllByRole('button', { name: /disable mfa/i })
      .find((b) => (b as HTMLButtonElement).type === 'submit');
    expect(submit).toBeDefined();
    await user.click(submit!);

    await waitFor(() => expect(post).toHaveBeenCalled());
    // The regression: before the fix this was `post('/auth/mfa/disable')` with
    // no body at all, which the endpoint answers with a 422.
    expect(post).toHaveBeenCalledWith('/auth/mfa/disable', {
      password: 'hunter2-correct-horse',
    });
  });

  it('never fires the request without a password', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    // Revealing the form must not itself call the endpoint...
    await user.click(screen.getByRole('button', { name: /disable mfa/i }));
    expect(post).not.toHaveBeenCalled();

    // ...and the submit stays disabled while the field is empty, so an empty
    // `password` (which the schema's min_length=1 also rejects) can't be sent.
    const submit = screen
      .getAllByRole('button', { name: /disable mfa/i })
      .find((b) => (b as HTMLButtonElement).type === 'submit') as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
  });

  it('surfaces the server error instead of a generic failure', async () => {
    post.mockRejectedValueOnce({ response: { data: { detail: 'Incorrect password' } } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);

    await user.click(screen.getByRole('button', { name: /disable mfa/i }));
    await user.type(await screen.findByLabelText(/current password/i, { selector: '#disable_mfa_password' }), 'wrong');
    const submit = screen
      .getAllByRole('button', { name: /disable mfa/i })
      .find((b) => (b as HTMLButtonElement).type === 'submit') as HTMLButtonElement;
    await user.click(submit);

    expect(await screen.findByText('Incorrect password')).toBeInTheDocument();
  });

  it('shows no password prompt when MFA is already off', async () => {
    setUser(false);
    renderWithProviders(<UserProfile />);

    expect(screen.getByRole('button', { name: /enable mfa/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /disable mfa/i })).toBeNull();
  });
});

describe('UserProfile organization', () => {
  it('shows the name of the organization, not its id', async () => {
    renderWithProviders(<UserProfile />);
    expect(await screen.findByText('Acme networks')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith('/organizations/org-1');
    expect(screen.queryByText('org-1')).not.toBeInTheDocument();
  });

  it('says so when the name cannot be read', async () => {
    get.mockRejectedValue(new Error('offline'));
    renderWithProviders(<UserProfile />);
    expect(await screen.findByText(/name could not be loaded/i)).toBeInTheDocument();
  });
});

/**
 * The server ends every session of the account on these three changes, this
 * one included; a password change also revokes the API keys. Without a word,
 * the next click just lands on the sign-in page.
 */
describe('UserProfile changes that sign you out', () => {
  const toLogin = (notice: string) =>
    waitFor(() => expect(navigate).toHaveBeenCalledWith('/login', { replace: true, state: { notice } }));

  it('says what a password change does, and goes to sign-in after it', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    expect(screen.getByText(/signs you out on every device, this one included, and revokes all your API keys/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/current password/i), 'old-made-up');
    await user.type(screen.getByLabelText(/^new password/i), 'New-made-up-1');
    await user.type(screen.getByLabelText(/confirm new password/i), 'New-made-up-1');
    await user.click(screen.getByRole('button', { name: /change password/i }));

    await toLogin('passwordChanged');
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it('stays when the password was not changed', async () => {
    post.mockRejectedValueOnce({ response: { data: { detail: 'Current password is incorrect' } } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.type(screen.getByLabelText(/current password/i), 'wrong');
    await user.type(screen.getByLabelText(/^new password/i), 'New-made-up-1');
    await user.type(screen.getByLabelText(/confirm new password/i), 'New-made-up-1');
    await user.click(screen.getByRole('button', { name: /change password/i }));
    expect(await screen.findByText('Current password is incorrect')).toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
    expect(navigate).not.toHaveBeenCalled();
  });

  it('goes to sign-in after MFA is turned off', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    expect(screen.getByText(/turning two-factor authentication on or off signs you out on every device/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /disable mfa/i }));
    await user.type(await screen.findByLabelText(/current password/i, { selector: '#disable_mfa_password' }), 'made-up{Enter}');
    await toLogin('mfaDisabled');
  });

  it('asks to enter the key by hand, and goes to sign-in after MFA is turned on', async () => {
    setUser(false);
    post.mockResolvedValueOnce({ data: { secret: 'MADEUPKEY', uri: 'otpauth://totp/x', backup_codes: ['A1B2C3D4E5'] } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.click(screen.getByRole('button', { name: /enable mfa/i }));
    await user.type(screen.getByLabelText('Current password', { selector: '#enable_mfa_password' }), 'made-up{Enter}');

    // The server sends no QR picture, so none is promised or drawn.
    expect(await screen.findByText('MADEUPKEY')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /copy/i })).toBeInTheDocument();
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    expect(screen.queryByText(/scan/i)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText(/enter code/i), '123456{Enter}');
    await toLogin('mfaEnabled');
  });

  /** Up to the wrong code of a first setup; the server answers it with `status` and `message`. */
  async function wrongCode(status: number, message: string) {
    setUser(false);
    post
      .mockResolvedValueOnce({ data: { secret: 'MADEUPKEY', uri: 'otpauth://totp/x', backup_codes: ['A1B2C3D4E5'] } })
      .mockRejectedValueOnce({ response: { status, data: { error: { code: status, message } } } });
    const user = userEvent.setup();
    renderWithProviders(<UserProfile />);
    await user.click(screen.getByRole('button', { name: /enable mfa/i }));
    await user.type(screen.getByLabelText('Current password', { selector: '#enable_mfa_password' }), 'made-up{Enter}');
    await user.type(await screen.findByLabelText(/enter code/i), '123456{Enter}');
  }

  it('keeps the key after a wrong code, and shows the attempts that are left', async () => {
    await wrongCode(400, 'Invalid MFA code. 2 attempts left. After that your account is signed out on every device.');
    expect(await screen.findByText(/2 attempts left/)).toBeInTheDocument();
    expect(screen.getByText('MADEUPKEY')).toBeInTheDocument();
    expect(screen.getByLabelText(/enter code/i)).toHaveValue('');
    expect(navigate).not.toHaveBeenCalled();
  });

  it('takes the key away when the setup has expired, and offers to start again', async () => {
    await wrongCode(400, 'This MFA setup has expired. Start it again.');
    expect(await screen.findByText(/this MFA setup has expired/i)).toBeInTheDocument();
    expect(screen.queryByText('MADEUPKEY')).toBeNull();
    expect(screen.getByRole('button', { name: /enable mfa/i })).toBeInTheDocument();
  });

  it('goes to sign-in with the reason when the last wrong code has ended the session', async () => {
    get.mockImplementation(async (url: string) => {
      if (url === '/auth/me') throw { response: { status: 401, data: {} } };
      return { data: { id: 'org-1', name: 'Acme networks' } };
    });
    await wrongCode(429, 'Too many wrong codes. Your account is signed out on every device now. Sign in again.');
    await toLogin('tooManyWrong');
  });
});

it('brings the answer into view: it stands above the forms, a whole phone screen away from the last one', async () => {
  const shown = vi.spyOn(Element.prototype, 'scrollIntoView');
  post.mockRejectedValue({ response: { status: 400, data: { detail: 'The password is wrong' } } });
  const user = userEvent.setup();
  renderWithProviders(<UserProfile />);
  await user.click(screen.getByRole('button', { name: /disable mfa/i }));
  await user.type(screen.getByLabelText(/current password/i, { selector: '#disable_mfa_password' }), 'made-up');
  shown.mockClear();
  await user.click(screen.getAllByRole('button', { name: /disable mfa/i }).slice(-1)[0]);
  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent('The password is wrong');
  expect(shown.mock.contexts.some((el) => (el as Element).contains(alert))).toBe(true);
  shown.mockRestore();
});

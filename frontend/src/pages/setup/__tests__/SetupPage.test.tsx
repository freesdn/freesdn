// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SetupPage, orchestration tests.
 *
 * The page mounts a sidebar + the current step component, decides whether
 * to navigate to /login when setup is already complete, and renders a
 * loader / error state while bootstrapping. We mock the heavy step
 * components so the test exercises only the orchestration logic.
 */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import SetupPage from '@/pages/setup/SetupPage';
import { useSetupStore } from '@/stores/setupStore';
import { useAuthStore, type User } from '@/stores/authStore';
import { setupApi } from '@/lib/setup-api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/setup-api', () => ({
  setupApi: {
    getStatus: vi.fn(),
  },
}));

// Replace the heavy step components with minimal harnesses so we can
// assert which one is mounted without pulling in every dependency.
vi.mock('@/pages/setup/steps/WelcomeStep', () => ({
  WelcomeStep: ({ onNext }: { onNext: () => void }) => (
    <button type="button" onClick={onNext} data-testid="welcome-next">
      WelcomeStep
    </button>
  ),
}));
vi.mock('@/pages/setup/steps/DatabaseStep', () => ({
  DatabaseStep: ({ onNext }: { onNext: () => void }) => (
    <button type="button" onClick={onNext} data-testid="database-next">
      DatabaseStep
    </button>
  ),
}));
vi.mock('@/pages/setup/steps/OrganizationStep', () => ({
  OrganizationStep: () => <div data-testid="organization-step">OrganizationStep</div>,
}));
vi.mock('@/pages/setup/steps/AdminStep', () => ({
  AdminStep: () => <div data-testid="admin-step">AdminStep</div>,
}));
vi.mock('@/pages/setup/steps/ModulesStep', () => ({
  ModulesStep: ({ onPrevious }: { onPrevious?: () => void }) => (
    <div data-testid="modules-step">{onPrevious && <button type="button" onClick={onPrevious}>Previous</button>}</div>
  ),
}));
vi.mock('@/pages/setup/steps/AccessModeStep', () => ({
  AccessModeStep: () => <div data-testid="access-step">AccessModeStep</div>,
}));
vi.mock('@/pages/setup/steps/ControllersStep', () => ({
  ControllersStep: () => <div data-testid="controllers-step">ControllersStep</div>,
}));
vi.mock('@/pages/setup/steps/CompleteStep', () => ({
  CompleteStep: () => <div data-testid="complete-step">CompleteStep</div>,
}));

const navigate = vi.fn();
vi.mock('react-router-dom', async (original) => ({
  ...(await original<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

const mockedGetStatus = setupApi.getStatus as unknown as Mock;

beforeEach(() => {
  useSetupStore.getState().reset();
  mockedGetStatus.mockReset();
  navigate.mockReset();
  useAuthStore.setState({ user: null, isAuthenticated: false, _isAuthInitialized: false });
});

describe('SetupPage', () => {
  it('shows the welcome step once the status check resolves as incomplete', async () => {
    mockedGetStatus.mockResolvedValueOnce({
      is_complete: false,
      current_step: 'welcome',
      steps_completed: [],
    });

    renderWithProviders(<SetupPage />);

    expect(await screen.findByTestId('welcome-next')).toBeInTheDocument();
  });

  it('advances through the canonical wizard ordering: Welcome → Database → Organization → Admin', async () => {
    mockedGetStatus.mockResolvedValueOnce({
      is_complete: false,
      current_step: 'welcome',
      steps_completed: [],
    });

    renderWithProviders(<SetupPage />);

    const user = userEvent.setup();
    await user.click(await screen.findByTestId('welcome-next'));
    expect(await screen.findByTestId('database-next')).toBeInTheDocument();

    await user.click(screen.getByTestId('database-next'));
    expect(await screen.findByTestId('organization-step')).toBeInTheDocument();

    // The store records each completed step exactly once.
    expect(useSetupStore.getState().stepsCompleted).toEqual([0, 1]);
    expect(useSetupStore.getState().currentStep).toBe(2);
  });

  it('renders the loading spinner before the status promise resolves', () => {
    // Return a never-resolving promise so we stay in the loading branch.
    mockedGetStatus.mockReturnValueOnce(new Promise(() => {}));
    const { container } = renderWithProviders(<SetupPage />);
    // The loader is a Lucide Loader2 svg, we can find it by class.
    expect(container.querySelector('.animate-spin')).not.toBeNull();
  });

  it('shows an error state when the status check fails', async () => {
    // What the web server in front answers while the API is still starting.
    mockedGetStatus.mockRejectedValueOnce({ response: { status: 502, data: '<html><h1>502 Bad Gateway</h1></html>' } });
    renderWithProviders(<SetupPage />);

    expect(await screen.findByText(/setup error/i)).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent(/not answering \(HTTP 502\)\. It may be restarting/);
  });
});

/** The server calls setup complete as soon as the admin and the organization exist. */
describe('SetupPage after a reload', () => {
  const INSTALLED = { is_complete: true, current_step: 'complete', steps_completed: [] };
  const ADMIN = { id: 'admin-1', is_superuser: true } as unknown as User;
  const progress = (currentStep: number) =>
    useSetupStore.setState({ currentStep, stepsCompleted: [0, 1, 2, 3, 4], adminId: 'admin-1' });
  const signIn = (user: User | null) =>
    act(() => useAuthStore.setState({ user, isAuthenticated: !!user, _isAuthInitialized: true }));

  beforeEach(() => mockedGetStatus.mockResolvedValue(INSTALLED));

  it('goes on with the unfinished wizard for the signed-in admin', async () => {
    progress(5);
    renderWithProviders(<SetupPage />);
    // Until the session is checked, neither the wizard nor the sign-in page.
    await waitFor(() => expect(mockedGetStatus).toHaveBeenCalled());
    expect(navigate).not.toHaveBeenCalled();

    signIn(ADMIN);

    expect(await screen.findByTestId('access-step')).toBeInTheDocument();
    expect(navigate).not.toHaveBeenCalled();
  });

  it('does not reopen a step from before the admin existed', async () => {
    progress(2);
    signIn(ADMIN);
    renderWithProviders(<SetupPage />);
    expect(await screen.findByTestId('modules-step')).toBeInTheDocument();
  });

  it.each([
    ['nobody is signed in', null],
    ['another account is signed in', { id: 'other', is_superuser: true } as unknown as User],
    ['the account is not a super admin', { id: 'admin-1', is_superuser: false } as unknown as User],
  ])('goes to sign-in when %s', async (_name, user) => {
    progress(5);
    signIn(user);
    renderWithProviders(<SetupPage />);
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/login', { replace: true }));
    expect(screen.queryByTestId('access-step')).not.toBeInTheDocument();
  });

  it('goes to sign-in when there is no unfinished progress, also for the admin', async () => {
    signIn(ADMIN);
    renderWithProviders(<SetupPage />);
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/login', { replace: true }));
  });
});

describe('SetupPage step list', () => {
  it('does not skip a step that was not confirmed', async () => {
    mockedGetStatus.mockResolvedValue({ is_complete: false, current_step: 'modules', steps_completed: [] });
    useSetupStore.setState({ currentStep: 5, stepsCompleted: [0, 1, 2, 3, 4] });
    renderWithProviders(<SetupPage />);
    expect(await screen.findByTestId('access-step')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /controllers/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /modules/i })).toBeEnabled();
  });

  it('does not go back before the admin account once it exists: the server refuses those steps from then on', async () => {
    mockedGetStatus.mockResolvedValue({ is_complete: false, current_step: 'modules', steps_completed: [] });
    useSetupStore.setState({ currentStep: 4, stepsCompleted: [0, 1, 2, 3], adminId: 'admin-1', organizationId: 'org-1' });
    renderWithProviders(<SetupPage />);
    expect(await screen.findByTestId('modules-step')).toBeInTheDocument();
    for (const name of [/welcome/i, /database/i, /organization/i, /admin/i]) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
    }
    expect(screen.queryByRole('button', { name: 'Previous' })).not.toBeInTheDocument();
  });
});

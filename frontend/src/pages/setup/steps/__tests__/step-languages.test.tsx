// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The names of the modules, their groups and the disk space row come from the server in English; the setup shows them in its language. */
import { createInstance } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import common from '../../../../../public/locales/es/common.json';
import setup from '../../../../../public/locales/es/setup.json';
import { setupApi } from '@/lib/setup-api';
import { CompleteStep } from '@/pages/setup/steps/CompleteStep';
import { ModulesStep } from '@/pages/setup/steps/ModulesStep';
import { WelcomeStep } from '@/pages/setup/steps/WelcomeStep';
import { useSetupStore } from '@/stores/setupStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

const i18n = createInstance();
const inSpanish = (page: React.ReactElement) => renderWithProviders(<I18nextProvider i18n={i18n}>{page}</I18nextProvider>);
const option = (id: string, name: string, category: string, requires: string[] = []) => ({ id, name, description: '', category, recommended: false, requires }) as never;
const OPTIONS = [option('network', 'Network management', 'Core'), option('firewall', 'Firewall', 'Security', ['network']), option('acme', 'Acme widgets', 'Acme')];

beforeEach(async () => {
  vi.restoreAllMocks();
  useSetupStore.getState().reset();
  if (!i18n.isInitialized) {
    await i18n.init({ lng: 'es', defaultNS: 'common', resources: { es: { common, setup } }, interpolation: { escapeValue: false }, react: { useSuspense: false } });
  }
});

it('modules: names, groups and what one needs', async () => {
  useSetupStore.getState().setEnabledModules(['network', 'firewall']);
  vi.spyOn(setupApi, 'getModules').mockResolvedValue(OPTIONS);
  inSpanish(<ModulesStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  expect(await screen.findByText('Gestión de red')).toBeInTheDocument();
  expect(screen.getByText('Requiere: Gestión de red')).toBeInTheDocument();
  expect(screen.getByText('Núcleo')).toBeInTheDocument();
  expect(screen.getByText('Seguridad')).toBeInTheDocument();
  expect(screen.getByText('Acme widgets')).toBeInTheDocument();
  await userEvent.setup().click(screen.getByText('Gestión de red'));
  expect(screen.getByRole('alert')).toHaveTextContent('Firewall');
});

it('last step: the chosen modules', () => {
  useSetupStore.getState().setAvailableModules(OPTIONS);
  useSetupStore.getState().setEnabledModules(['network', 'acme']);
  inSpanish(<CompleteStep />);
  expect(screen.getByText('Gestión de red')).toBeInTheDocument();
  expect(screen.getByText('Acme widgets')).toBeInTheDocument();
});

it('welcome: the disk space', async () => {
  const welcome = { version: '27.01.0', stack: [], all_requirements_met: true, requirements: [
    { name: 'Python', required: '3.13+', actual: '3.14.2', passed: true },
    { name: 'Disk space', required: '1 GB free', actual: '212.4 GB free', passed: true },
  ] };
  vi.spyOn(setupApi, 'getWelcome').mockResolvedValue(welcome as never);
  inSpanish(<WelcomeStep onNext={vi.fn()} />);
  expect(await screen.findByText('Espacio en disco')).toBeInTheDocument();
  expect(screen.getByText('Requerido: 1 GB de espacio libre')).toBeInTheDocument();
  expect(screen.getByText('212.4 GB de espacio libre')).toBeInTheDocument();
  expect(screen.getByText('3.14.2')).toBeInTheDocument();
});

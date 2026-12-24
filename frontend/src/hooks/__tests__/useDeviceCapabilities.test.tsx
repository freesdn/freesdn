// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The server gives the reason why a control is off in English. Known ones are shown in the language of the page. */
import { waitFor } from '@testing-library/react';
import { createInstance } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { expect, it, vi } from 'vitest';
import common from '../../../public/locales/es/common.json';
import { deviceControlApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { useDeviceCapabilities } from '../useDeviceCapabilities';

let reason: (key: string) => string | undefined;
const Probe = () => { reason = useDeviceCapabilities('d1').getDisabledReason; return null; };

it('translates the reasons it knows and passes on the others', async () => {
  vi.spyOn(deviceControlApi, 'getCapabilities').mockResolvedValue({
    data: { effective_caps: {}, profile_restrictions: { 'port.poe_control': 'A device of this type does not have it', 'port.admin_control': 'Something new' } },
  } as never);
  const i18n = createInstance();
  await i18n.init({ lng: 'es', defaultNS: 'common', resources: { es: { common } } });
  renderWithProviders(<I18nextProvider i18n={i18n}><Probe /></I18nextProvider>);
  await waitFor(() => expect(reason('port.poe_control')).toBe('Un dispositivo de este tipo no lo tiene'));
  expect(reason('port.admin_control')).toBe('Something new');
  expect(reason('port.vlan_config')).toBeUndefined();
});

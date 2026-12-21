// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The IDS settings form starts from the gateway's settings, and Update writes every field. Opened before the
 * settings were read (still reading, or the read failed) it offered IDS off with no interfaces, and Update wrote that
 * to the gateway. Edit now waits for the settings, and says why.
 */
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayIdsTab, type GatewayIdsTabProps } from '../GatewayIdsTab';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const props = {
  idsStatusData: null, idsAlerts: [], idsAlertsLoading: false, idsRulesData: undefined,
  idsRulesLoading: false, crowdsecData: null, crowdsecLoading: false,
} as unknown as GatewayIdsTabProps;

describe('IDS settings Edit', () => {
  it('is disabled, with the reason, until the settings are read', () => {
    const onEdit = vi.fn();
    render(<GatewayIdsTab {...props} idsSettings={{}} onEditSettings={onEdit} />);
    const edit = screen.getByRole('button', { name: /GatewayIdsTab.actions.edit$/ });
    expect(edit).toBeDisabled();
    fireEvent.click(edit);
    expect(onEdit).not.toHaveBeenCalled();
  });

  it('opens once they are', () => {
    const onEdit = vi.fn();
    render(<GatewayIdsTab {...props} idsSettings={{ enabled: true, interfaces: ['wan'] }} onEditSettings={onEdit} />);
    const edit = screen.getByRole('button', { name: /GatewayIdsTab.actions.edit$/ });
    expect(edit).toBeEnabled();
    fireEvent.click(edit);
    expect(onEdit).toHaveBeenCalledTimes(1);
  });
});

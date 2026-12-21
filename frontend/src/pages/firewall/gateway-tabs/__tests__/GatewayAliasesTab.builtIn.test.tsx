// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense lists its built-in aliases (bogons, sshlockout, __lan_network ...) with the box's own. The backend marks
 * them `automatic` / `editable` and refuses a write (3862fbd6d), and reads five more alias types it used to call
 * "host". The table names every type, a built-in alias says so and offers no Edit or Delete, and an alias of a type
 * the dialog cannot offer keeps its type when edited.
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayAliasesTab } from '../GatewayAliasesTab';
import { aliasTypeKey } from '../aliasTypes';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const row = (text: string) => within(screen.getByText(text).closest('tr')!);

describe('OPNsense built-in aliases', () => {
  it('names each alias type, and leaves an unknown one as sent', () => {
    expect(aliasTypeKey('networkgroup')).toBe('GatewayAliasesTab.types.networkgroup');
    expect(aliasTypeKey('internal')).toBe('GatewayAliasesTab.types.internal');
    expect(aliasTypeKey('somethingnew')).toBeNull();
    expect(aliasTypeKey(undefined)).toBeNull();
  });

  it('marks a built-in alias and offers no edit on it', () => {
    render(
      <GatewayAliasesTab
        aliasesLoading={false}
        onAddAlias={vi.fn()}
        onEditAlias={vi.fn()}
        onDeleteAlias={vi.fn()}
        vendor="opnsense"
        aliases={[
          { uuid: '9a2f4b18-3c7d-4e51-8b06-c1d9f4a27e3f', name: 'HQ_AND_BRANCH', alias_type: 'networkgroup', content: ['A', 'B'], automatic: false, editable: true },
          { uuid: 'bogons', name: 'bogons', alias_type: 'external', content: [], automatic: true, editable: false },
          { uuid: '__lan_network', name: '__lan_network', alias_type: 'internal', content: ['10.10.0.0/16'], automatic: true, editable: false },
          { uuid: 'x1', name: 'ODD', alias_type: 'somethingnew', content: ['1'] },
        ]}
      />,
    );
    expect(row('HQ_AND_BRANCH').getByText('GatewayAliasesTab.types.networkgroup')).toBeInTheDocument();
    expect(row('HQ_AND_BRANCH').getAllByRole('button')).toHaveLength(2);
    for (const name of ['bogons', '__lan_network']) {
      expect(row(name).getByText('GatewayAliasesTab.builtIn')).toBeInTheDocument();
      expect(row(name).queryByRole('button')).toBeNull();
    }
    expect(row('__lan_network').getByText('GatewayAliasesTab.types.internal')).toBeInTheDocument();
    expect(row('ODD').getByText('somethingnew')).toBeInTheDocument();
  });
});

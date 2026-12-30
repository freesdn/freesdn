// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a controller reports as null is not known: the card gives no verdict for it. */
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';

import { ConfigTab } from '../ConfigTab';

const read = (data: unknown) => ({ data, error: null, isLoading: false, refetch: () => undefined });

it.each([[null, false], [false, true]])('DHCP snooping, MAC check reported as %s: said %s', (verify_mac, said) => {
  const none = read({});
  render(<ConfigTab stp={none} acl={read([])} qos={none} dhcpSnooping={read({ enabled: true, verify_mac })} />);
  expect(screen.queryByText('No') !== null).toBe(said);
});

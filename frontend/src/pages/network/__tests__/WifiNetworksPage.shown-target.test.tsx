// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import WifiNetworksPage from '../WifiNetworksPage';

windowsKeepTheirTarget({ path: '/network/wifi', page: <WifiNetworksPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Add network', 'Create network', 'Create network'],
  ['Actions for Acme-Corp', 'Delete', 'Delete network'],
  ['Actions for Acme-Corp', 'Edit', 'Save changes'],
  ['Actions for Acme-Corp', 'Disable'],
  [{ tick: /^Select (?!all)/ }, 'Delete', /^Delete/],
  [{ tick: /^Select (?!all)/ }, 'Disable'],
]);

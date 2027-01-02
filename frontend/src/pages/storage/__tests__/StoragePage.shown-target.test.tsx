// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Two storage appliances with the same content: each window writes to the one that was shown when it was opened. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import StoragePage from '../StoragePage';

windowsKeepTheirTarget({ path: '/storage', page: <StoragePage /> }, [demoIds.truenas], [
  ['New dataset', 'Stage dataset'],
  ['Scrub: tank', 'Stage scrub'],
  ['Snapshot: tank/vm-images', 'Stage snapshot'],
  [/^Open pending changes panel/, /^Apply storage/, 'Apply'],
  [/^Open pending changes panel/, /^Discard storage/, 'Discard'],
  [/^Open pending changes panel/, 'Apply all', /^Apply \d/],
]);

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import StorageLocationsPage from '../StorageLocationsPage';

windowsKeepTheirTarget({ path: '/backups/storage-locations', page: <StorageLocationsPage /> }, [], [
  ['Add storage location', 'Create'],
  ['Actions for Appliance volume', 'Edit', 'Save changes'],
]);

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import NVRListPage from '../NVRListPage';

windowsKeepTheirTarget({ path: '/cameras/nvrs', page: <NVRListPage />, site: demoIds.hq }, [demoIds.hikvision, demoIds.hq], [
  ['Add NVR', 'Discover channels'],
  ['Actions for HQ Hikvision NVR', 'Delete', 'Delete'],
  ['Table view', { tick: /^Select (?!all)/ }, 'Sync all'],
  ['Table view', { tick: /^Select (?!all)/ }, 'Delete', /^Delete/],
], { 'post /cameras/nvrs/discover': { device_type: 'nvr', nvr: { name: 'NVR', model: 'M', firmware: '1' }, channels: [] } });

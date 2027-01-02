// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import TemplatesPage from '../TemplatesPage';

windowsKeepTheirTarget({ path: '/voip/templates', page: <TemplatesPage />, site: demoIds.hq }, [demoIds.hq], [
  ['New template', 'Create'],
  ['Actions for HQ desk phone', 'Edit', 'Update'],
  ['Actions for HQ desk phone', 'Duplicate', 'Create'],
  ['Actions for HQ desk phone', 'Delete', 'Delete template'],
]);

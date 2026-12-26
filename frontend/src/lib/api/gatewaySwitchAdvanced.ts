// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The staged switch changes of an Omada site (/api/v1/gateway-switch-advanced/*), for the Pending Changes page.
 * No page reads or stages these settings: no recording of a controller holds their addresses.
 */
import { api } from './client';
import type { PendingChangeResponse } from './gatewayCommon';

const prefix = (controllerId: string, siteId: string) =>
  `/gateway-switch-advanced/${controllerId}/sites/${siteId}`;

export const gatewaySwitchAdvancedApi = {
  listPending: (
    controllerId: string,
    siteId: string,
    params?: { status?: string; limit?: number },
  ) =>
    api.get<PendingChangeResponse[]>(
      `${prefix(controllerId, siteId)}/changes`,
      { params },
    ),
};

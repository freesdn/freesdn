// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { QueryClient } from '@tanstack/react-query';

/** The kept lists and counts of fired alerts, of every page and of the sidebar badge. */
export const WITH_ALERTS = ['alert-instances', 'alert-instances-all', 'sidebar-alert-instances', 'dashboard-alerts', 'dashboard-rule-alerts', 'alert-rules-stats'];
/** The same for incidents, with the alerts of the one that is open. */
export const WITH_INCIDENTS = ['incidents', 'incidents-all', 'incident-events', 'sidebar-incidents', 'correlation-stats'];
/** The reports count both. */
const REPORTS = ['enterprise-analytics', 'dashboard-enterprise-analytics'];

const forget = (queryClient: QueryClient, keys: string[]) =>
  keys.forEach((key) => void queryClient.invalidateQueries({ queryKey: [key] }));

/** After alerts were acknowledged, resolved, silenced or fired. Each page kept its own copy, so the others showed the old state. */
export const forgetAlertLists = (queryClient: QueryClient) => forget(queryClient, [...WITH_ALERTS, ...REPORTS]);

/** After incidents were changed or found. */
export const forgetIncidentLists = (queryClient: QueryClient) => forget(queryClient, [...WITH_INCIDENTS, ...REPORTS]);

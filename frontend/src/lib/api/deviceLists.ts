// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { QueryClient } from '@tanstack/react-query';

/** The kept lists and counts that show devices, of every page. */
export const WITH_DEVICES = ['devices', 'switches', 'access-points', 'site-devices', 'firmware', 'topology-graph', 'sites', 'health-device-total', 'dashboard-summary'];
/** Removing a controller removes its devices and what was read from it (backend controllers.py, delete_controller). */
export const WITH_A_CONTROLLER = ['controllers', ...WITH_DEVICES, 'vlans', 'wifi-networks', 'port-profiles'];
/** What the page of one controller shows. Not after its removal: the page would ask for a controller that is gone. */
export const ONE_CONTROLLER = ['controller', 'controller-metadata'];
/** The lists and overviews that show gateways, and the site-role map and drift of the Gateway page. */
export const WITH_GATEWAYS = ['fw-gateways', 'fw-gateways-summary', 'gateway'];

const forget = (queryClient: QueryClient, keys: string[]) =>
  keys.forEach((key) => void queryClient.invalidateQueries({ queryKey: [key] }));

/** After devices were added or removed. A page read before that kept its list for up to 5 minutes. */
export const forgetDeviceLists = (queryClient: QueryClient) => forget(queryClient, WITH_DEVICES);

/** After a controller was removed. */
export const forgetControllerLists = (queryClient: QueryClient) => forget(queryClient, WITH_A_CONTROLLER);

/** After a gateway was added, changed or removed. Its paired controller and its site role follow it (backend paired_controller.py). */
export const forgetGatewayLists = (queryClient: QueryClient) => forget(queryClient, [...WITH_GATEWAYS, ...WITH_A_CONTROLLER]);

/** After a port or its PoE was switched. The PoE page and the switch page each read the ports themselves. */
export const forgetPorts = (queryClient: QueryClient) => forget(queryClient, ['switch-ports', 'poe-ports', 'poe-switches']);

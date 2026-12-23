// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * VoIP Module - Frontend Manifest
 *
 * Multi-page architecture:
 *  - Fleet Dashboard (overview)
 *  - Phones (list + detail)
 *  - Discovery (network scanning)
 *  - Config Templates
 *  - Firmware Management
 *  - PBX Systems
 *  - Extensions & Ring Groups
 *  - Call History / CDR
 *  - Voicemail Inbox
 */
import { lazy } from 'react';
import {
  Phone, LayoutDashboard, Radar,
  Server, Hash, PhoneCall, Voicemail,
} from 'lucide-react';
import type { FrontendModuleManifest } from '../types';

// One lazy component per page, shared by every route that renders it. A
// separate `lazy()` per route gave sibling routes (/voip/phones/:id and
// /voip/phones/:id/:tab, /voip/extensions and /voip/extensions/:tab) different
// component types, so React remounted the whole page on a tab click.
const FleetDashboardPage = lazy(() => import('@/pages/voip/FleetDashboardPage'));
const PhoneDetailPage = lazy(() => import('@/pages/voip/PhoneDetailPage'));
const PBXDetailPage = lazy(() => import('@/pages/voip/PBXDetailPage'));
const ExtensionsPage = lazy(() => import('@/pages/voip/ExtensionsPage'));

export const voipModule: FrontendModuleManifest = {
  id: 'voip',
  name: 'VoIP',
  description: 'GDMS-style phone fleet management, PBX, extensions, call history, voicemail',
  icon: Phone,
  color: '#10b981',
  routes: [
    // Fleet dashboard (default landing page)
    {
      path: '/voip',
      component: FleetDashboardPage,
      title: 'VoIP · Fleet Dashboard',
    },
    // Phone fleet management
    {
      path: '/voip/phones',
      component: lazy(() => import('@/pages/voip/PhonesListPage')),
      title: 'VoIP · Phones',
    },
    {
      path: '/voip/phones/:id',
      component: PhoneDetailPage,
      title: 'VoIP · Phone Detail',
    },
    {
      path: '/voip/phones/:id/:tab',
      component: PhoneDetailPage,
      title: 'VoIP · Phone Detail',
    },
    // Network discovery
    {
      path: '/voip/discovery',
      component: lazy(() => import('@/pages/voip/DiscoveryPage')),
      title: 'VoIP · Discovery',
    },
    // Config templates
    {
      path: '/voip/templates',
      component: lazy(() => import('@/pages/voip/TemplatesPage')),
      title: 'VoIP · Config Templates',
    },
    // Firmware management
    {
      path: '/voip/firmware',
      component: lazy(() => import('@/pages/voip/FirmwarePage')),
      title: 'VoIP · Firmware',
    },
    // PBX systems
    {
      path: '/voip/pbx/:id/:tab',
      component: PBXDetailPage,
      title: 'VoIP · PBX Detail',
    },
    {
      path: '/voip/pbx/:id',
      component: PBXDetailPage,
      title: 'VoIP · PBX Detail',
    },
    {
      path: '/voip/pbx',
      component: lazy(() => import('@/pages/voip/PBXPage')),
      title: 'VoIP · PBX Systems',
    },
    // Extensions & Ring Groups
    {
      path: '/voip/extensions',
      component: ExtensionsPage,
      title: 'VoIP · Extensions',
    },
    {
      path: '/voip/extensions/:tab',
      component: ExtensionsPage,
      title: 'VoIP · Extensions',
    },
    // Call Logs / CDR
    {
      path: '/voip/calls',
      component: lazy(() => import('@/pages/voip/CallLogsPage')),
      title: 'VoIP · Call History',
    },
    // Voicemail
    {
      path: '/voip/voicemail',
      component: lazy(() => import('@/pages/voip/VoicemailPage')),
      title: 'VoIP · Voicemail',
    },
    // Any other address below /voip: the landing page, as in the other modules
    {
      path: '/voip/*',
      component: FleetDashboardPage,
      title: 'VoIP · Fleet Dashboard',
    },
  ],
  navItems: [
    { name: 'VoIP',        path: '/voip',            icon: LayoutDashboard, section: 'network', order: 12 },
    { name: 'Phones',      path: '/voip/phones',     icon: Phone,           section: 'network', order: 13 },
    { name: 'Discovery',   path: '/voip/discovery',  icon: Radar,           section: 'network', order: 14 },
    { name: 'PBX Systems', path: '/voip/pbx',        icon: Server,          section: 'network', order: 15 },
    { name: 'Extensions',  path: '/voip/extensions', icon: Hash,            section: 'network', order: 16 },
    { name: 'Call History', path: '/voip/calls',      icon: PhoneCall,       section: 'network', order: 17 },
    { name: 'Voicemail',   path: '/voip/voicemail',  icon: Voicemail,       section: 'network', order: 18 },
  ],
};

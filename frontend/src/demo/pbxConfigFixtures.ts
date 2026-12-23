// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the last sync read from a demo PBX besides its extensions, trunks and queues (GET /voip/pbx/{id}/config).
 * Field names are FreePBX's own: the server passes these lists on as it read them.
 */
import { demoMediaIds } from './fixtures';

const MODULES = [
  'announcement', 'backup', 'blacklist', 'callrecording', 'certman', 'conferences', 'contactmanager', 'core', 'findmefollow',
  'framework', 'ivr', 'manager', 'music', 'paging', 'parking', 'queues', 'recordings', 'ringgroups', 'timeconditions', 'voicemail',
];

const EMPTY = {
  outbound_routes: [], followme: [], announcements: [], paging_groups: [], daynight: [], blacklist: [], certificates: [],
  admin_users: [], time_conditions: [], contacts: [], system_recordings: [], music_on_hold: [], ami_managers: [], backup_jobs: [],
  sip_settings: {}, parking: {}, feature_codes: [], installed_modules: MODULES.slice(0, 12),
};

const HQ: Record<keyof typeof EMPTY, unknown> = {
  outbound_routes: [
    { name: 'National', outcid: '+15550100', seq: 1 },
    { name: 'International', outcid: '+15550100', seq: 2 },
  ],
  followme: [{ ext: '102' }, { ext: '113' }],
  announcements: [
    { announcement_id: '1', description: 'Opening hours', recording_id: '2', allow_skip: '1', post_dest: 'ivr-1,s,1' },
    { announcement_id: '2', description: 'Holiday notice', recording_id: '3', allow_skip: '0', post_dest: 'app-blackhole,hangup,1' },
  ],
  paging_groups: [{ page_group: '590', description: 'Warehouse speakers', is_default: '0' }],
  daynight: [{ ext: '0', dest: 'ivr-1,s,1', description: 'Main line' }],
  blacklist: [{ number: '+15550199' }],
  certificates: [{ basename: 'pbx.example.com', type: 'le', description: 'Web and SIP TLS', default: 'yes' }],
  admin_users: [{ username: 'voice-admin', deptname: 'IT' }],
  time_conditions: [
    { displayname: 'Office hours', timezone: 'America/Chicago', truegoto: 'ivr-1,s,1', falsegoto: 'ivr-2,s,1', mode: 'time-group' },
    { displayname: 'Holidays', timezone: 'America/Chicago', truegoto: 'app-announcement-2,s,1', falsegoto: 'timeconditions,1,1', mode: 'calendar-group' },
  ],
  contacts: [
    { displayname: 'Northline Supply', email: 'orders@northline.example', company: 'Northline Supply', department: 'Orders' },
    { displayname: 'Harborline Freight', email: 'dispatch@harborline.example', company: 'Harborline Freight', department: 'Dispatch' },
  ],
  system_recordings: [
    { displayname: 'Main greeting', filename: 'custom/main-greeting', languages: 'en' },
    { displayname: 'Opening hours', filename: 'custom/opening-hours', languages: 'en' },
    { displayname: 'Holiday notice', filename: 'custom/holiday-notice', languages: 'en' },
  ],
  music_on_hold: [{ category: 'default', type: 'files', random: true, format: 'wav' }],
  ami_managers: [{ name: 'freesdn', permit: '10.10.10.5/255.255.255.255', read: ['system', 'call', 'agent', 'user', 'reporting'], write: ['system', 'call', 'originate'] }],
  backup_jobs: [{ name: 'Nightly full', description: 'Every night, seven copies kept' }],
  sip_settings: { rtpstart: '10000', rtpend: '20000', codecs: 'ulaw, alaw, g722', tlsportasigned: '5061' },
  parking: { parkext: '700', numslots: '8', parkingtime: '45' },
  feature_codes: ['*30', '*32', '*43', '*60', '*65', '*70', '*72', '*73', '*97', '*98'],
  installed_modules: MODULES,
};

export const demoPbxConfigSections = (pbxId: string): Record<keyof typeof EMPTY, unknown> => (pbxId === demoMediaIds.pbxHq ? HQ : EMPTY);

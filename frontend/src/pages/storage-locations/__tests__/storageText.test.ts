// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The add-storage form took every name and label from the server, which has them in English only. */
import i18n from 'i18next';
import { expect, it } from 'vitest';
import { demoBackupStorageTypes } from '@/demo/fixtures';
import en from '../../../../public/locales/en/backup.json';
import es from '../../../../public/locales/es/backup.json';
import zh from '../../../../public/locales/zh/backup.json';
import { storageFieldLabel, storageFieldPlaceholder, storageTypeDescription, storageTypeName } from '../storageText';

const t = i18n.getFixedT('en', 'backup');

it('has a word in every language for each kind and setting the server offers', () => {
  for (const lang of [en, es, zh]) {
    const words = lang.StorageLocationsPage as unknown as {
      types: Record<string, { name: string; description: string }>;
      fieldLabels: Record<string, string>;
    };
    for (const type of demoBackupStorageTypes.types) {
      expect(words.types[type.id]?.name, type.id).toBeTruthy();
      expect(words.types[type.id]?.description, type.id).toBeTruthy();
      for (const field of type.fields) expect(words.fieldLabels[field.name], `${type.id}.${field.name}`).toBeTruthy();
    }
  }
});

it('uses the word of the kind where the same setting means something else', () => {
  expect(storageFieldLabel(t, 'local', { name: 'path', label: 'Storage Path' })).toBe('Folder');
  expect(storageFieldLabel(t, 'webdav', { name: 'path', label: 'Path' })).toBe('Path');
});

it("keeps the server's text for a kind or a setting it does not know", () => {
  expect(storageTypeName(t, 'azure', { name: 'Azure Blob' })).toBe('Azure Blob');
  expect(storageTypeName(t, 'azure')).toBe('azure');
  expect(storageTypeDescription(t, { id: 'azure' as never, description: 'A container' })).toBe('A container');
  expect(storageFieldLabel(t, 'azure', { name: 'container', label: 'Container' })).toBe('Container');
  expect(storageFieldPlaceholder(t, { name: 'bucket', placeholder: 'my-backups' })).toBe('my-backups');
  expect(storageFieldPlaceholder(t, { name: 'password' })).toBe('');
});

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { useEffect } from 'react';
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { Form, FormControl, FormField, FormItem, FormMessage } from '../form';
import { ShortcutsCheatsheet } from '../shortcuts-cheatsheet';

function bundle(lng: string, ns: string) {
  return JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/${lng}/${ns}.json`), 'utf-8'));
}

async function instance(lng: string) {
  const i = i18next.createInstance();
  await i.use(initReactI18next).init({
    lng,
    fallbackLng: 'en',
    defaultNS: 'common',
    ns: ['common', 'errors'],
    resources: {
      en: { common: bundle('en', 'common'), errors: bundle('en', 'errors') },
      [lng]: { common: bundle(lng, 'common'), errors: bundle(lng, 'errors') },
    },
    interpolation: { escapeValue: false },
  });
  return i;
}

function NameField({ message }: { message: string }) {
  const form = useForm<{ name: string }>({ defaultValues: { name: '' } });
  useEffect(() => {
    form.setError('name', { type: 'custom', message });
  }, [form, message]);
  return (
    <Form {...form}>
      <FormField
        control={form.control}
        name="name"
        render={({ field }) => (
          <FormItem>
            <FormControl>
              <input {...field} />
            </FormControl>
            <FormMessage />
          </FormItem>
        )}
      />
    </Form>
  );
}

describe('FormMessage in the app language', () => {
  it('shows a schema message in Spanish and Chinese', async () => {
    const es = await instance('es');
    const { unmount } = render(
      <I18nextProvider i18n={es}>
        <NameField message="Name is required" />
      </I18nextProvider>,
    );
    expect(await screen.findByText('El nombre es obligatorio')).toBeInTheDocument();
    unmount();

    const zh = await instance('zh');
    render(
      <I18nextProvider i18n={zh}>
        <NameField message="VLAN ID must be 1-4094" />
      </I18nextProvider>,
    );
    expect(await screen.findByText('VLAN ID 必须在 1 到 4094 之间')).toBeInTheDocument();
  });

  it('keeps a message it has no translation for', async () => {
    const es = await instance('es');
    render(
      <I18nextProvider i18n={es}>
        <NameField message="Port 22 is already used by sshd" />
      </I18nextProvider>,
    );
    expect(await screen.findByText('Port 22 is already used by sshd')).toBeInTheDocument();
  });
});

describe('ShortcutsCheatsheet in the app language', () => {
  it('names actions and groups in Spanish', async () => {
    const es = await instance('es');
    render(
      <I18nextProvider i18n={es}>
        <ShortcutsCheatsheet open onOpenChange={() => {}} />
      </I18nextProvider>,
    );
    expect(await screen.findByText('Ir a Dispositivos')).toBeInTheDocument();
    expect(screen.getByText('Abrir la paleta de comandos')).toBeInTheDocument();
    expect(screen.getByText('Navegación')).toBeInTheDocument();
    expect(screen.queryByText('Go to Devices')).not.toBeInTheDocument();
    // One Ctrl K, not "Ctrl K o Ctrl K" (jsdom is not a Mac).
    expect(screen.queryByText('o')).not.toBeInTheDocument();
  });
});

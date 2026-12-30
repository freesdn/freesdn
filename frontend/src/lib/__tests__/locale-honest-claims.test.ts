// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Promises that no part of FreeSDN keeps. A camera hold is a file on the server with its SHA-256 hash: nobody seals the
 * storage or the copy, and what a court accepts is not ours to say. An Ollama server may stand anywhere: the policy
 * "local only" keeps chats from OpenAI and Anthropic, no more. The assistant has no switch for "write tools": it can always
 * propose a change, which then waits under Pending Changes. A device that only an agent's scans see is judged by those
 * scans (backend services/scan_sightings.py), not by a clock of 30 minutes.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

const LOCALES = resolve(process.cwd(), 'public/locales');
const read = (lang: string) => readdirSync(join(LOCALES, lang)).filter((file) => file.endsWith('.json'))
  .map((file) => [`${lang}/${file}`, readFileSync(join(LOCALES, lang, file), 'utf8')] as const);

const PROMISES: Record<string, RegExp> = {
  en: /court|tamper-(evident|proof) storage|grant write tools|stops seeing it for 30 minutes|sealed copy|stays on-premise/i,
  es: /tribunal|a prueba de manipulaciones|herramientas de escritura|deja de verlo durante 30 minutos|copia sellada|permanecen en las instalaciones/i,
  zh: /法庭|防篡改存储|授予写入工具|30 分钟未再发现|封存副本|数据保留在本地/,
};

it.each(Object.keys(PROMISES))('promises nothing in %s that FreeSDN does not keep', (lang) => {
  const files = read(lang);
  expect(files.length).toBeGreaterThan(20);
  expect(files.filter(([, text]) => PROMISES[lang].test(text)).map(([name]) => name)).toEqual([]);
});

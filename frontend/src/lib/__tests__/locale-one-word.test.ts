// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * One thing, one name. A device that is offline was "Desconectado", "Desconectada", "Fuera de línea" and "Sin conexión"
 * on four Spanish pages, and a client was blocked with two different Chinese words.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

const LOCALES = resolve(process.cwd(), 'public/locales');
type Tree = { [key: string]: string | Tree };
const flat = (tree: Tree, at: string): [string, string][] => Object.entries(tree)
  .flatMap(([key, value]) => (typeof value === 'string' ? [[`${at}.${key}`, value] as [string, string]] : flat(value, `${at}.${key}`)));
const read = (lang: string) => new Map(readdirSync(join(LOCALES, lang)).filter((file) => file.endsWith('.json'))
  .flatMap((file) => flat(JSON.parse(readFileSync(join(LOCALES, lang, file), 'utf8')), file)));
const en = read('en');

it.each([['es', 'Sin conexión'], ['zh', '离线']])('has one word for Offline in %s', (lang, word) => {
  const texts = read(lang);
  const labels = [...en].filter(([key, text]) => text.trim() === 'Offline' && texts.has(key)).map(([key]) => key);
  expect(labels.length).toBeGreaterThan(20);
  expect(labels.filter((key) => texts.get(key) !== word).map((key) => `${key}: ${texts.get(key)}`)).toEqual([]);
});

it('blocks a client with one word in Chinese', () => {
  expect([...read('zh')].filter(([, text]) => text.includes('屏蔽')).map(([key]) => key)).toEqual([]);
});

/** The texts whose English matches `of` and that lack the word; `but` names the English of another thing with the same word. */
const without = (lang: string, of: RegExp, word: RegExp, but?: RegExp) => {
  const texts = read(lang);
  const about = [...en].map(([key, text]) => [key, text.replace(/\{\{.*?\}\}/g, '')]).filter(([key, text]) => of.test(text) && !but?.test(text) && texts.has(key)).map(([key]) => key);
  expect(about.length).toBeGreaterThan(3);
  return about.filter((key) => !word.test(texts.get(key)!)).map((key) => `${key}: ${texts.get(key)}`);
};

// "Health check" is "comprobación de estado", and a disk is "en buen estado".
it('has one word for health in Spanish', () => {
  expect(without('es', /\bhealth\b/i, /salud/i, /health[- ]check|health not checked|health assessment|certificate/i)).toEqual([]);
});

it('acknowledges an alert and a camera event with one word in Spanish', () => {
  expect(without('es', /\b(?:un)?acknowledged?\b(?!, )/i, /reconoc/i, /waiting for agent/i)).toEqual([]);
});

it('has one word for the picture of a camera in Spanish', () => {
  expect(without('es', /\bsnapshots?\b/i, /instantánea/i, /^config-snapshot$/)).toEqual([]);
});

// The time something runs ("Uptime: 3 d") and the share of time it was there ("Uptime 99.9 %") are two things.
it.each([['es', /tiempo de actividad|períodos?\b|enrutador/i], ['zh', /正常运行(?:时间|率)|在线时长|双重身份验证|视频墙|墙面|本安装/]])('does not use the words that were given up in %s', (lang, gone) => {
  expect([...read(lang)].filter(([, text]) => gone.test(text)).map(([key, text]) => `${key}: ${text}`)).toEqual([]);
});

it('has one word for an alert in Chinese; 警报 is only the severity of a log line', () => {
  expect([...read('zh')].filter(([, text]) => text.includes('警报')).map(([key]) => key)).toEqual(['collector.json.LogExplorerPage.severity.alert']);
});

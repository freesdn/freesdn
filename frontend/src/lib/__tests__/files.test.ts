// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Every file the app gives out: no cell runs as a formula, names keep their letters, a cut file says so. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { savedFiles } from '@/test-utils/savedFiles';
import { csvTime, cutFileName, downloadCsv, escapeCell, saveServerCsv } from '../csv';
import { fileNamePart, fileNameTime } from '../saveFile';

afterEach(() => vi.restoreAllMocks());

describe('a cell a spreadsheet could take for a formula', () => {
  it.each([
    [' =1+1', "' =1+1"],
    ['\u00A0@SUM(A1)', "'\u00A0@SUM(A1)"],
    ['\u200B=1+1', "'\u200B=1+1"],
    ['\uFF1D1+1', "'\uFF1D1+1"],
    ['\uFF20SUM(A1)', "'\uFF20SUM(A1)"],
    ['\n=1+1', '"\'\n=1+1"'],
  ])('is text after a blank and in full width: %j', (value, cell) => {
    expect(escapeCell(value)).toBe(cell);
  });

  it('is text after a semicolon too, where a Spanish or German spreadsheet starts a new cell', () => {
    expect(escapeCell('a;=1+1;b')).toBe("a;'=1+1;b");
    expect(escapeCell('a; +1+1;@x')).toBe("a;' +1+1;'@x");
  });

  it.each(['-67', 'a;b', 'plain', 'x = y', 'a-b', '交换机'])('leaves %s as it is', (value) => {
    expect(escapeCell(value)).toBe(value);
  });
});

describe('the name of a file', () => {
  it('says that rows are missing, and how many', () => {
    expect(cutFileName('devices', 1000, 10_000)).toBe('devices-first-1000-of-10000');
    expect(cutFileName('logs', 50_000, 'more')).toBe('logs-first-50000');
    expect(cutFileName('devices', 700, 700)).toBe('devices');
  });

  it.each([
    ['Entrée 前门', 'Entrée_前门'],
    ['Hall, north "A"', 'Hall,_north_A'],
    ['a/b\\c:d*e?f<g>h|i', 'a_b_c_d_e_f_g_h_i'],
    ['two\nlines', 'two_lines'],
    ['gpj.\u202Eexe', 'gpj._exe'],
    ['../../etc', 'etc'],
    ['  ', 'camera'],
    ['...', 'camera'],
    [null, 'camera'],
  ])('keeps the letters of %j and nothing a computer refuses', (name, part) => {
    expect(fileNamePart(name, 'camera')).toBe(part);
  });

  it('stays short, and never cuts a sign in two', () => {
    expect([...fileNamePart('😀'.repeat(200), 'x')]).toHaveLength(80);
    // With the u flag this finds only half a sign
    expect(fileNamePart('😀'.repeat(200), 'x')).not.toMatch(/[\uD800-\uDFFF]/u);
  });

  it('has the time with its zone, the same on every computer', () => {
    const zone = process.env.TZ;
    process.env.TZ = 'Asia/Kathmandu';
    expect(fileNameTime(Date.UTC(2026, 11, 31, 16, 5, 9))).toBe('2026-12-31_16-05-09Z');
    process.env.TZ = zone;
  });
});

it('a time in a file has its zone, and a text that is no time stays', () => {
  expect(csvTime('2026-12-31T01:00:00-08:00')).toBe('2026-12-31T09:00:00.000Z');
  expect(csvTime('2026-12-31T01:00:00')).toMatch(/Z$/);
  expect(csvTime('unknown')).toBe('unknown');
  expect(csvTime(null)).toBe('');
});

it('a spreadsheet reads the accents, in a file of the page and in one of the server', async () => {
  const saved = savedFiles();
  downloadCsv('mine', 'name\nTüre 交换机');
  await saveServerCsv('server.csv', new Blob(['name\nTüre 交换机']));
  await saveServerCsv('marked.csv', new Blob(['\uFEFFname\nTüre 交换机']));
  await vi.waitFor(() => expect(saved.files).toHaveLength(3));
  expect(saved.files.map((f) => f.name)).toEqual(['mine.csv', 'server.csv', 'marked.csv']);
  for (const { text } of saved.files) expect(text).toBe('\uFEFFname\nTüre 交换机');
});

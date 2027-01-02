// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { AxiosError } from 'axios';
import { describe, expect, it, vi } from 'vitest';
import { FIRMWARE_MAX, fileProblem, isDocument, packed, packedText, textOf, tooLong, uploadFailure, UPLOAD_MAX, VAULT_MAX } from '../intake';

const file = (name: string, content: BlobPart = 'x', type = '') => new File([content], name, { type });
const sized = (name: string, size: number) => Object.defineProperty(file(name), 'size', { value: size });

describe('a file before it is sent', () => {
  it('is right', () => { expect(fileProblem(file('配置 Entrée.ZIP'), { ends: ['.zip'] })).toBeUndefined(); });
  it('is of another kind, empty or too big, with its name and the limit', () => {
    expect(fileProblem(file('a.csv'), { ends: ['.zip'], takes: 'a ZIP file (.zip)' })).toBe('“a.csv” is not what goes here. Choose a ZIP file (.zip).');
    expect(fileProblem(file('a.zip', ''))).toBe('“a.zip” is empty. Choose another file.');
    expect(fileProblem(sized('a.zip', UPLOAD_MAX))).toBeUndefined();
    expect(fileProblem(sized('a.zip', 62_000_000))).toBe('“a.zip” has 62 MB. The server takes up to 50 MB here.');
    expect(fileProblem(sized('a.bin', 499 * 1024 ** 2), { max: FIRMWARE_MAX })).toBeUndefined();
    expect(fileProblem(sized('a.bin', 512 * 1024 ** 2), { max: FIRMWARE_MAX })).toBe('“a.bin” has 512 MB. The server takes up to 500 MB here.');
    expect(fileProblem(sized('a.fsdnvault', 210 * 1024 ** 2), { max: VAULT_MAX })).toBe('“a.fsdnvault” has 210 MB. The server takes up to 200 MB here.');
    expect(fileProblem(sized('a.iso', 5 * 1024 ** 3), { max: 4 * 1024 ** 3 })).toBe('“a.iso” has 5 GB. The server takes up to 4 GB here.');
  });
  it('a picture or a table is no firmware, an unknown ending may be one', () => {
    expect([file('a.png'), file('a.xlsx'), file('a', 'x', 'image/png'), file('a.csv')].map(isDocument)).toEqual([true, true, true, true]);
    expect([file('a.bin'), file('digicap.dav'), file('a.img'), file('firmware'), file('a.zip', 'x', 'application/zip')].map(isDocument)).toEqual([false, false, false, false, false]);
  });
});

describe('the text of a file', () => {
  const utf16 = (text: string) => new Uint8Array([0xff, 0xfe, ...new Uint8Array(Uint16Array.from([...text].map((c) => c.charCodeAt(0))).buffer)]);
  it('is read as its editor saved it', async () => {
    expect(await textOf(file('a', '\ufeffé 配'))).toBe('é 配');
    expect(await textOf(file('a', utf16('é 配')))).toBe('é 配');
  });
  it('is no text in an old code page', async () => { expect(await textOf(file('a', new Uint8Array([0x5a, 0xfc, 0x72])))).toBeNull(); });
  it('is the same after it is packed', async () => {
    const small = await packed(file('配置.json', '{"a": 1}'));
    expect(small.name).toBe('配置.json.gz');
    expect(gunzipSync(new Uint8Array(await small.arrayBuffer())).toString()).toBe('{"a": 1}');
  });
});

describe('a large text', () => {
  const unpacked = async (packedFile: File | null) => gunzipSync(new Uint8Array(await packedFile!.arrayBuffer())).toString();
  it('goes out packed without being read, and without the mark in front', async () => {
    const plain = file('a.json', '{"a": 1}');
    const whole = vi.spyOn(plain, 'arrayBuffer');
    expect(await unpacked(await packedText(plain))).toBe('{"a": 1}');
    expect(whole).not.toHaveBeenCalled();
    const marked = await packedText(file('配置.json', '\ufeff{"é": 1}'));
    expect([marked!.name, await unpacked(marked)]).toEqual(['配置.json.gz', '{"é": 1}']);
  });
  it('is read when the server cannot: UTF-16', async () => {
    for (const mark of [[0xff, 0xfe], [0xfe, 0xff]]) expect(await packedText(file('a.json', new Uint8Array([...mark, 0x7b, 0])))).toBeNull();
  });
});

describe('an upload that failed', () => {
  const answer = (status: number, data: unknown) => new AxiosError('x', 'ERR_BAD_REQUEST', { method: 'post', url: '/plugins/install' } as never, {}, { status, data, statusText: '', headers: {}, config: {} as never });
  const lost = new AxiosError('Network Error', 'ERR_NETWORK', undefined, {});
  it('says the words of the server', async () => {
    expect(await uploadFailure(answer(400, { detail: 'Not a ZIP file' }), file('a'), 'LOST')).toEqual({ text: 'Not a ZIP file' });
  });
  it('says that the work may be done when no answer came', async () => {
    expect(await uploadFailure(lost, file('a'), 'LOST')).toEqual({ text: 'LOST' });
    // The web server's own page: the API stopped while it worked on the file, or took too long.
    for (const status of [502, 504]) expect(await uploadFailure(answer(status, '<html>Bad Gateway</html>'), file('a'), 'LOST', 'Not installed')).toEqual({ text: 'LOST' });
    expect(await uploadFailure(answer(502, { detail: 'The device refused the file' }), file('a'), 'LOST')).toEqual({ text: 'The device refused the file' });
  });
  it('says that the file was changed after it was chosen', async () => {
    const changed = Object.assign(file('a.zip'), { slice: () => ({ arrayBuffer: () => Promise.reject(new DOMException('x', 'NotReadableError')) }) });
    expect(await uploadFailure(lost, changed as unknown as File, 'LOST')).toEqual({ text: '“a.zip” was changed or moved after you chose it. Choose it again.', chooseAgain: true });
  });
});

it('a text that is too long says how long it is, counted as the server counts', () => {
  expect(tooLong('ab', 2)).toBeUndefined();
  expect(tooLong('😀😀', 2)).toBeUndefined();
  expect(tooLong('abc', 2)).toBe('The text has 3 characters. At most 2 are possible.');
});

it.each(['Caddyfile', 'nginx.conf', 'nginx/http-only.conf', 'nginx/ssl.conf'])('%s lets through what the pages allow', (name) => {
  const conf = readFileSync(resolve(__dirname, '../../..', name), 'utf8');
  const mib = (route: string) => {
    const at = name === 'Caddyfile'
      ? new RegExp(`request_body @${route.includes('firmware') ? 'firmware' : 'vault'}_upload \\{\\s*max_size (\\d+)MiB`)
      // First it refuses an address that was written another way.
      : new RegExp(`location ~ \\^/api/v1/${route}/\\?\\$ \\{\\s*(?:if [^\\n]*\\{[^}]*\\}\\s*)?client_max_body_size (\\d+)m;`);
    return Number(at.exec(conf)?.[1]);
  };
  expect(mib('firmware/upload') * 1024 ** 2).toBeGreaterThan(FIRMWARE_MAX);
  expect(mib('setup/restore') * 1024 ** 2).toBeGreaterThan(VAULT_MAX);
  expect(name === 'Caddyfile' ? /max_size 50MB/.test(conf) : /client_max_body_size 50m;/.test(conf)).toBe(true);
});

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkForUpdate, checkServer, connectNow, serverAnswered, useServerReach, whenServerAnswers } from '../serverReach';

let answer: () => Promise<Response>;
const ask = vi.fn(() => answer());
const status = (code: number, body = '') => async () => new Response(body, { status: code });
const gone = async () => { throw new TypeError('Failed to fetch'); };

beforeEach(() => {
  vi.useFakeTimers();
  ask.mockClear();
  answer = status(200);
  vi.stubGlobal('fetch', ask);
  useServerReach.setState({ awaySince: null, returns: 0, updated: false });
  vi.spyOn(Math, 'random').mockReturnValue(0);
});
afterEach(async () => {
  answer = status(200);
  await vi.advanceTimersByTimeAsync(4_000);
  document.head.querySelectorAll('script').forEach((s) => s.remove());
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('is the server there', () => {
  it.each([[200, true], [401, true], [404, true], [429, true], [502, false], [503, false]])('an answer %i means there: %s', async (code, there) => {
    answer = status(code);
    expect(await checkServer()).toBe(there);
    expect(useServerReach.getState().awaySince === null).toBe(there);
  });

  it('a server that takes the question and never answers is away', async () => {
    ask.mockImplementationOnce(((_url: string, init: RequestInit) => new Promise((_ok, no) => init.signal!.addEventListener('abort', () => no(new Error('aborted'))))) as never);
    const asked = checkServer();
    await vi.advanceTimersByTimeAsync(5_100);
    expect(await asked).toBe(false);
  });

  it('keeps the time of the first missing answer, and asks once at a time', async () => {
    answer = gone;
    const start = Date.now();
    await Promise.all([checkServer(), checkServer(), checkServer()]);
    expect(ask).toHaveBeenCalledTimes(1);
    // What fails meanwhile does not add questions.
    for (let n = 0; n < 50; n += 1) await checkServer();
    expect(ask).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(useServerReach.getState().awaySince).toBe(start);
    answer = status(200);
    await vi.advanceTimersByTimeAsync(3_010);
    expect(useServerReach.getState()).toMatchObject({ awaySince: null, returns: 1 });
    const total = ask.mock.calls.length;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(ask).toHaveBeenCalledTimes(total);
  });

  it('believes any other answer at once, and "Try now" connects again even when the server was there', async () => {
    answer = gone;
    await checkServer();
    serverAnswered();
    expect(useServerReach.getState()).toMatchObject({ awaySince: null, returns: 1 });
    answer = status(200);
    await connectNow();
    expect(useServerReach.getState().returns).toBe(2);
  });

  it('is there when it answers other questions, however long this one takes on a slow machine', async () => {
    ask.mockImplementationOnce(((_url: string, init: RequestInit) => new Promise((_ok, no) => init.signal!.addEventListener('abort', () => no(new Error('aborted'))))) as never);
    const asked = checkServer();
    await vi.advanceTimersByTimeAsync(3_000);
    serverAnswered();
    await vi.advanceTimersByTimeAsync(2_100);
    expect(await asked).toBe(true);
    expect(useServerReach.getState().awaySince).toBeNull();
  });

  it('does not send every open page to a server that has just started: each waits for its turn, and says so', async () => {
    vi.mocked(Math.random).mockReturnValue(0.5);
    answer = gone;
    await checkServer();
    answer = status(200);
    await vi.advanceTimersByTimeAsync(4_400);
    expect(useServerReach.getState()).toMatchObject({ awaySince: expect.any(Number), returns: 0 });
    await vi.advanceTimersByTimeAsync(200);
    expect(useServerReach.getState()).toMatchObject({ awaySince: null, returns: 1 });
  });

  it('"Try now" does not wait for a turn', async () => {
    vi.mocked(Math.random).mockReturnValue(0.99);
    answer = gone;
    await checkServer();
    answer = status(200);
    await connectNow();
    expect(useServerReach.getState()).toMatchObject({ awaySince: null, returns: 1 });
    await vi.advanceTimersByTimeAsync(10_000);
    expect(useServerReach.getState().returns).toBe(1);
  });

  it('is there behind a sign-in proxy, which sends the question to its own sign-in page', async () => {
    // What the browser gives for a redirect that is not followed. Followed, it ended on another host as "no answer".
    answer = async () => ({ type: 'opaqueredirect', status: 0 }) as Response;
    expect(await checkServer()).toBe(true);
    expect(ask).toHaveBeenLastCalledWith(expect.stringContaining('/health/live'), expect.objectContaining({ credentials: 'same-origin', redirect: 'manual' }));
  });

  it('tells who waits when it answers', async () => {
    answer = gone;
    const back = vi.fn();
    void whenServerAnswers().then(back);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(back).not.toHaveBeenCalled();
    answer = status(200);
    await vi.advanceTimersByTimeAsync(3_010);
    expect(back).toHaveBeenCalledTimes(1);
  });
});

describe('is this tab still the release of the server', () => {
  const page = (entry: string) => `<!doctype html><head><script src="/theme-init.js"></script><script type="module" crossorigin src="${entry}"></script></head>`;
  beforeEach(() => {
    const mine = document.createElement('script');
    mine.type = 'module';
    mine.setAttribute('src', '/assets/index-OLD.js');
    // jsdom would load it.
    mine.setAttribute('data-test', '');
    document.head.append(mine);
  });

  it.each([
    ['another entry file', status(200, page('/assets/index-NEW.js')), true],
    ['the same one', status(200, page('/assets/index-OLD.js')), false],
    ['no start page yet', status(503, page('/assets/index-NEW.js')), false],
    ['no answer', gone, false],
    ['some other page, of a hotel network for example', status(200, '<p>Please pay</p>'), false],
  ])('%s', async (_what, reply, updated) => {
    answer = reply;
    await checkForUpdate();
    expect(useServerReach.getState().updated).toBe(updated);
  });
});

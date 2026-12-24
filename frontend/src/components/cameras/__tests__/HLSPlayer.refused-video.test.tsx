// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * hls.js only logs an error of the video element. A video the browser refused to load kept the spinner for good. A damaged
 * picture is another matter: hls.js loads the video again by itself, so the player must not give up on it, unless the
 * video never gets past it (E1281).
 */
import { act, fireEvent, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Handler = (event: string, data: { type: string; details: string; fatal: boolean }) => void;
const hls = vi.hoisted(() => ({ supported: true, configs: [] as Record<string, unknown>[], destroy: vi.fn(), handlers: {} as Record<string, Handler> }));
vi.mock('hls.js', () => ({
  default: class {
    static isSupported = () => hls.supported;
    static Events = { MANIFEST_PARSED: 'manifest', ERROR: 'error' };
    static ErrorTypes = { NETWORK_ERROR: 'network', MEDIA_ERROR: 'media' };
    constructor(config: Record<string, unknown>) { hls.configs.push(config); }
    loadSource() {} attachMedia() {} startLoad() {} recoverMediaError() {}
    on(name: string, handler: Handler) { hls.handlers[name] = handler; }
    destroy = hls.destroy;
  },
}));
import { HLSPlayer } from '../HLSPlayer';

beforeEach(() => {
  hls.supported = true; hls.configs.length = 0; hls.destroy.mockReset();
  vi.spyOn(HTMLMediaElement.prototype, 'play').mockResolvedValue(undefined);
  vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => {});
  vi.spyOn(HTMLMediaElement.prototype, 'load').mockImplementation(() => {});
  vi.spyOn(HTMLMediaElement.prototype, 'canPlayType').mockReturnValue('maybe');
});
afterEach(() => { vi.restoreAllMocks(); });

const REFUSED = 4;
const DAMAGED = 3;
const fail = (video: HTMLVideoElement, code: number) => {
  Object.defineProperty(video, 'error', { configurable: true, value: { code } });
  act(() => { fireEvent.error(video); });
};

it.each([
  ['a refused video with hls.js', true, REFUSED],
  ['a refused video with the browser alone', false, REFUSED],
  ['a damaged picture with the browser alone', false, DAMAGED],
])('reports %s', (_name, supported, code) => {
  hls.supported = supported;
  const onError = vi.fn();
  const view = render(<HLSPlayer src="/recording.m3u8" live={false} onError={onError} />);
  const video = view.container.querySelector('video')!;
  expect(view.container.querySelector('.animate-spin')).toBeInTheDocument();
  fail(video, code);
  expect(onError).toHaveBeenCalledTimes(1);
  expect(view.container.querySelector('.animate-spin')).not.toBeInTheDocument();
  expect(view.container.querySelector('p')?.textContent).toBe(onError.mock.calls[0][0]);
  view.unmount();
  fireEvent.error(video);
  expect(onError).toHaveBeenCalledTimes(1);
});

it('leaves a damaged picture to hls.js', () => {
  const onError = vi.fn();
  const view = render(<HLSPlayer src="/recording.m3u8" live={false} onError={onError} />);
  fail(view.container.querySelector('video')!, DAMAGED);
  expect(onError).not.toHaveBeenCalled();
  expect(view.container.querySelector('p')).not.toBeInTheDocument();
  expect(hls.destroy).not.toHaveBeenCalled();
});

describe('a part of the recording that the buffer refuses', () => {
  const report = (details: string, fatal = false) => act(() => { hls.handlers.error('error', { type: 'media', details, fatal }); });
  function open(live = false) {
    const onError = vi.fn();
    const view = render(<HLSPlayer src="/recording.m3u8" live={live} onError={onError} />);
    return { onError, view, video: view.container.querySelector('video')! };
  }

  it('ends the video when it does not move on, and says so once', () => {
    const { onError, view } = open();
    for (let i = 0; i < 4; i++) report('bufferAppendingError');
    expect(onError).not.toHaveBeenCalled();
    report('bufferAppendingError');
    expect(onError).toHaveBeenCalledTimes(1);
    expect(hls.destroy).toHaveBeenCalledTimes(1);
    expect(view.container.querySelector('.animate-spin')).not.toBeInTheDocument();
    // The page above shows this reason: the same words, in the user's language.
    expect(view.container.querySelector('p')?.textContent).toBe(onError.mock.calls[0][0]);
  });

  it.each([
    ['the picture moves on in between', 'bufferAppendingError', false, 3],
    ['the server is still converting the next part', 'bufferStalledError', false, 0],
    ['the stream is live', 'bufferAppendingError', true, 0],
  ])('goes on when %s', (_name, details, live, seconds) => {
    const { onError, video } = open(live);
    for (let i = 0; i < 12; i++) { video.currentTime = i * seconds; report(details); }
    expect(onError).not.toHaveBeenCalled();
    expect(hls.destroy).not.toHaveBeenCalled();
  });

  it('leaves no spinner after the last try at a fatal error', () => {
    const { onError, view, video } = open();
    for (let i = 0; i < 3; i++) report('fragParsingError', true);
    act(() => { fireEvent.waiting(video); });
    report('fragParsingError', true);
    expect(onError).toHaveBeenCalledTimes(4);
    expect(hls.destroy).toHaveBeenCalledTimes(1);
    expect(view.container.querySelector('.animate-spin')).not.toBeInTheDocument();
  });
});

it('starts the worker of hls.js from our own address, not from a blob', () => {
  render(<HLSPlayer src="/recording.m3u8" />);
  expect(hls.configs[0]).toMatchObject({ enableWorker: true, workerPath: expect.stringMatching(/hls\.worker.*\.js/) });
});

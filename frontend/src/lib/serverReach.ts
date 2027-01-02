// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Does the FreeSDN server answer at all?
 *
 * A page that stays open sees its server go away and come back: an update, a restart, a broken line. The pages only
 * knew their own failed reads, so a list without a timer showed the numbers from before as if nothing had happened.
 * Whoever loses the server (the event line, a request without an answer) asks here; this file asks a small address
 * until it answers again. A server that says no, or is busy, is there.
 */
import { create } from 'zustand';
import { isDemoMode } from '@/demo/mode';
import { API_URL } from './api/baseUrl';

interface ServerReach {
  /** Since when the server has not answered, or null while it does. */
  awaySince: number | null;
  /** Counts how often the server came back, or somebody asked to connect again now. */
  returns: number;
  /** This tab runs the page files of another release than the server has now. */
  updated: boolean;
}

export const useServerReach = create<ServerReach>(() => ({ awaySince: null, returns: 0, updated: false }));

const ASK_AGAIN_MS = 3_000;
/** After a restart every open page of everybody would read all that is on it at once, from a server that has just begun. */
const SPREAD_MS = 3_000;
const ANSWER_WITHIN_MS = 5_000;

let asking: Promise<boolean> | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;
/** Counts the answers to everything else. */
let otherAnswers = 0;

/** Behind a sign-in proxy the question takes the proxy's cookies along. Sent to its sign-in page all the same, it was answered. */
async function answers(): Promise<boolean> {
  const gone = new AbortController();
  const limit = setTimeout(() => gone.abort(), ANSWER_WITHIN_MS);
  try {
    const answer = await fetch(`${API_URL}/api/v1/health/live`, { cache: 'no-store', credentials: 'same-origin', redirect: 'manual', signal: gone.signal });
    return answer.status < 500;
  } catch {
    return false;
  } finally {
    clearTimeout(limit);
  }
}

function isBack(): void {
  if (timer) clearTimeout(timer);
  timer = null;
  const { awaySince, returns } = useServerReach.getState();
  if (awaySince !== null) useServerReach.setState({ awaySince: null, returns: returns + 1 });
}

/**
 * Asks the server whether it is there. While it does not answer, it is asked again every few seconds, and what fails
 * in the meantime does not add questions of its own unless `now` is set.
 */
export function checkServer({ now = false } = {}): Promise<boolean> {
  if (isDemoMode) return Promise.resolve(true);
  if (timer && !now) return Promise.resolve(false);
  asking ??= (async () => {
    if (timer) clearTimeout(timer);
    timer = null;
    const since = Date.now();
    const answersBefore = otherAnswers;
    const there = (await answers()) || otherAnswers > answersBefore;
    const { awaySince } = useServerReach.getState();
    // Until its turn has come the page keeps saying that what it shows is from before.
    if (there && awaySince !== null) timer = setTimeout(isBack, Math.random() * SPREAD_MS);
    else if (!there) {
      if (awaySince === null) useServerReach.setState({ awaySince: since });
      timer = setTimeout(() => void checkServer({ now: true }), ASK_AGAIN_MS);
    }
    return there;
  })().finally(() => { asking = null; });
  return asking;
}

/** Somebody pressed "Try now": when the server answers, everything connects again without a wait. */
export async function connectNow(): Promise<void> {
  const { returns } = useServerReach.getState();
  if (!(await checkServer({ now: true }))) return;
  isBack();
  if (useServerReach.getState().returns === returns) useServerReach.setState({ returns: returns + 1 });
}

/** Something else got an answer from the server, so it is there, also when it is too slow for the question above. */
export function serverAnswered(): void {
  otherAnswers += 1;
  if (useServerReach.getState().awaySince !== null) isBack();
}

/** Resolves as soon as the server answers. */
export async function whenServerAnswers(): Promise<void> {
  if (await checkServer()) return;
  await new Promise<void>((resolve) => {
    const stop = useServerReach.subscribe(({ awaySince }) => {
      if (awaySince !== null) return;
      stop();
      resolve();
    });
  });
}

const entryScript = (page: Document) => page.querySelector('script[type="module"][src]')?.getAttribute('src') ?? null;

/** Compares the start page the server gives now with the one this tab was opened with. */
export async function checkForUpdate(): Promise<void> {
  const mine = entryScript(document);
  if (isDemoMode || !mine || useServerReach.getState().updated) return;
  try {
    const answer = await fetch(import.meta.env.BASE_URL, { cache: 'no-store' });
    if (!answer.ok) return;
    const now = entryScript(new DOMParser().parseFromString(await answer.text(), 'text/html'));
    if (now && now !== mine) useServerReach.setState({ updated: true });
  } catch {
    // Not now: the next time the server comes back it is compared again.
  }
}

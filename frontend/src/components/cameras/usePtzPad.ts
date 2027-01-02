// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The one PTZ handler for every pad: hold to move, let go to stop.
 *
 * A camera keeps turning until it is told to stop, so the rules are strict:
 *  - A Stop follows a move that was really sent, or a click on Stop, and
 *    nothing else. Passing the pointer over a button sends nothing.
 *  - The Stop after a move waits until the camera answered that move (or it
 *    failed: the camera may have started anyway). Two requests at once have no
 *    order, and a Stop that arrives first leaves the camera turning.
 *  - A click on Stop goes out at once. When a move or a trip to a preset is still
 *    open it goes out again after that one settled, for the same reason, and what
 *    was waiting its turn is dropped.
 *  - Every way a press can end stops the camera: pointer up anywhere, a
 *    cancelled or lost pointer, key up, focus leaving the button, the window or
 *    tab losing focus, the pad being blocked, another camera, and unmounting.
 *  - When the page itself is closed, a Stop that waits for its move goes out at
 *    once: nothing runs in the page any more when that move is answered. That
 *    also holds when the pad was closed before the page.
 */
import { useCallback, useEffect, useRef } from 'react';
import type { KeyboardEvent, MouseEvent, PointerEvent } from 'react';
import { camerasApi } from '@/lib/api';

interface Press {
  /** The pointer that holds the button, or 'key'. */
  by: number | 'key';
  /** The sender at the time of the press, so the Stop goes to the same camera. */
  send: (action: string) => Promise<unknown>;
  sent: boolean;
  released: boolean;
}

export interface PtzPadOptions {
  cameraId: string;
  speed: number;
  /** Whether moves are allowed now. Turning false while a button is held stops the camera. */
  enabled: boolean;
  /** A move or preset the camera did not take ('move'), or a Stop it did not confirm ('stop'). */
  onFailed: (what: 'move' | 'stop', error: unknown) => void;
  /** The camera took a move or preset. */
  onMoved?: () => void;
}

const isPressKey = (key: string) => key === 'Enter' || key === ' ';

export function usePtzPad({ cameraId, speed, enabled, onFailed, onMoved }: PtzPadOptions) {
  // A Stop that fails after a move that failed says nothing new.
  const moveFailedRef = useRef(false);
  const send = async (action: string, preset?: number) => {
    try {
      await camerasApi.ptzControl(cameraId, action, speed, preset);
      if (action === 'stop') return;
      moveFailedRef.current = false;
      onMoved?.();
    } catch (error) {
      if (action !== 'stop') {
        moveFailedRef.current = true;
        onFailed('move', error);
      } else if (!moveFailedRef.current) {
        onFailed('stop', error);
      }
    }
  };

  const sendRef = useRef(send);
  sendRef.current = send;
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;
  const heldRef = useRef<Press | null>(null);
  const lastRef = useRef<Promise<unknown> | null>(null);
  /** The Stop of the last move, which may wait for that move to be answered; sends it, once. */
  const waitingStopRef = useRef<(() => Promise<unknown>) | null>(null);
  /** Clicks on Stop so far. */
  const stopsRef = useRef(0);

  /** Runs a command after every one before it has settled; at once when none is open. */
  const run = useCallback((command: () => Promise<unknown>) => {
    const next = (lastRef.current ? lastRef.current.then(command) : command()).catch(() => undefined);
    lastRef.current = next;
    void next.then(() => { if (lastRef.current === next) lastRef.current = null; });
  }, []);

  const release = useCallback(() => {
    const press = heldRef.current;
    if (!press) return;
    heldRef.current = null;
    press.released = true;
    if (!press.sent) return;
    let gone = false;
    const stop = () => {
      if (gone) return Promise.resolve();
      gone = true;
      window.removeEventListener('pagehide', stop);
      return press.send('stop');
    };
    waitingStopRef.current = stop;
    // By itself and not with the pad's listeners: they are gone once the pad is closed.
    window.addEventListener('pagehide', stop);
    run(stop);
  }, [run]);

  const start = (action: string, by: Press['by']) => {
    if (heldRef.current || !enabledRef.current) return;
    const press: Press = { by, send: sendRef.current, sent: false, released: false };
    heldRef.current = press;
    run(() => {
      // Let go before its turn came: neither the move nor its Stop is needed.
      if (press.released) return Promise.resolve();
      press.sent = true;
      return press.send(action);
    });
  };

  useEffect(() => {
    if (!enabled) release();
  }, [enabled, release]);

  useEffect(() => release, [cameraId, release]);

  useEffect(() => {
    const onPointerEnd = (e: Event) => {
      if (heldRef.current?.by === (e as globalThis.PointerEvent).pointerId) release();
    };
    const onHidden = () => { if (document.hidden) release(); };
    const onPageClosed = () => { release(); void waitingStopRef.current?.(); };
    window.addEventListener('pointerup', onPointerEnd);
    window.addEventListener('pointercancel', onPointerEnd);
    window.addEventListener('blur', release);
    document.addEventListener('visibilitychange', onHidden);
    window.addEventListener('pagehide', onPageClosed);
    return () => {
      window.removeEventListener('pointerup', onPointerEnd);
      window.removeEventListener('pointercancel', onPointerEnd);
      window.removeEventListener('blur', release);
      document.removeEventListener('visibilitychange', onHidden);
      window.removeEventListener('pagehide', onPageClosed);
    };
  }, [release]);

  /** Props for a pad button that sends `action` while it is held. */
  const hold = (action: string) => ({
    onPointerDown: (e: PointerEvent<HTMLElement>) => {
      if (e.button !== 0) return;
      // Keeps the pointer on this button, also when it leaves the window.
      try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* the window listeners cover it */ }
      start(action, e.pointerId);
    },
    onLostPointerCapture: (e: PointerEvent<HTMLElement>) => {
      if (heldRef.current?.by === e.pointerId) release();
    },
    // A long press must not open the browser's menu, which would take the pointer away.
    onContextMenu: (e: MouseEvent<HTMLElement>) => e.preventDefault(),
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      if (!isPressKey(e.key)) return;
      e.preventDefault();
      if (!e.repeat) start(action, 'key');
    },
    onKeyUp: (e: KeyboardEvent<HTMLElement>) => {
      if (isPressKey(e.key) && heldRef.current?.by === 'key') release();
    },
    onBlur: () => {
      if (heldRef.current?.by === 'key') release();
    },
  });

  return {
    hold,
    /** The Stop button: goes out at once, and again after a command that is open now. */
    stop: () => {
      moveFailedRef.current = false;
      stopsRef.current += 1;
      const isOpen = lastRef.current !== null;
      void send('stop');
      if (isOpen) run(() => send('stop'));
    },
    /** After the Stop of a move just made, or that Stop would end the trip to the preset. */
    goToPreset: (preset: number) => {
      const stops = stopsRef.current;
      // Stop was clicked while this one waited its turn: it is no longer wanted.
      run(() => (stopsRef.current === stops ? send('preset', preset) : Promise.resolve()));
    },
  };
}

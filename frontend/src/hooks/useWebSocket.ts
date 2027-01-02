// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useRef, useCallback, useMemo } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { getCookie, getWebSocketUrl } from '../lib/api';
import { useAuthStore } from '../stores/authStore';
import { isDemoMode } from '@/demo/mode';
import { WITH_ALERTS } from '@/lib/api/alertLists';
import { ONE_CONTROLLER, WITH_A_CONTROLLER, WITH_DEVICES, WITH_GATEWAYS } from '@/lib/api/deviceLists';
import { checkForUpdate, checkServer, serverAnswered, useServerReach } from '@/lib/serverReach';
import { refreshAfterPbxSync } from '@/pages/voip/refreshAfterPbxSync';

type ConnectionStatus = 'connecting' | 'online' | 'offline';

interface WebSocketMessage {
  type: string;
  data: unknown;
  timestamp?: string;
}

interface UseWebSocketOptions {
  url?: string;
  enabled?: boolean;
  reconnectAttempts?: number;
  reconnectInterval?: number;
  heartbeatInterval?: number;
  batchInterval?: number;
  onMessage?: (message: WebSocketMessage) => void;
  /** Called when connection status changes · use to sync with external store
   *  without causing re-renders of the host component. */
  onStatusChange?: (status: ConnectionStatus) => void;
  /** Override the default firehose subscription set. A secondary, page-scoped
   *  socket (e.g. DiscoveryPage) should pass only what it needs (['discovery.*'])
   *  so it doesn't also receive, and re-dispatch, camera/vpn/pbx events that
   *  the global App socket already handles. */
  subscriptions?: string[];
  /** When false, suppress the global window CustomEvent dispatches
   *  (freesdn:camera-event / camera-status / vpn-event / pbx-sync). The app-wide
   *  socket fires these once; a second page-scoped socket must NOT duplicate
   *  them. Defaults to true. */
  dispatchWindowEvents?: boolean;
}

/**
 * Every event family that `handleMessage` acts on and the server lets an account ask for (backend ws_rbac.py). A family
 * missing here never arrives: network, gateway, Fabric, backup and overlay events had their handling but no entry.
 */
const DEFAULT_SUBSCRIPTIONS = [
  'device.*', 'controller.*', 'discovery.*',
  'alert.*', 'sla.*',
  'pbx.*', 'camera.*', 'nvr.*', 'vpn.*',
  'network.*', 'gateway.*', 'fabric.*', 'backup.*', 'overlay.*', 'omada.*',
];

/** Events name a list again and again on a busy network. It is read at most once in this time. */
const LIST_REST_MS = 5_000;

/** What happened while the line was down was told to nobody. All that is on screen is read again, at most once in this time. */
const CATCH_UP_REST_MS = 30_000;

/** After the server was away the last read can have failed as a whole, so the next one waits only this long. */
const RETURN_REST_MS = 5_000;

/** The line opens within this time after the server is back, or it is kept away by something in between. */
const LINE_OPENS_WITHIN_MS = 3_000;

const DEFAULT_OPTIONS = {
  enabled: true,
  // NOTE: previously capped at 10 attempts, after the cap the socket
  // would never come back, so a 30-second network blip permanently
  // detached the UI from realtime updates until a manual page reload.
  // We set this very high (effectively no cap) and still apply
  // exponential backoff with jitter so we don't pound the server.
  reconnectAttempts: 1000,
  reconnectInterval: 1000,
  heartbeatInterval: 30000,
  batchInterval: 2000,
  onMessage: () => {},
};

export function useWebSocket(options: UseWebSocketOptions = {}) {
  // Get the WebSocket URL dynamically from the API configuration
  const wsUrl = useMemo(() => options.url || getWebSocketUrl(), [options.url]);
  const opts = { ...DEFAULT_OPTIONS, ...options, url: wsUrl };
  const queryClient = useQueryClient();

  // Use ref for status to avoid re-rendering the host component on every
  // connecting ↔ offline cycle during reconnection.  Components that need
  // the connection status should read it from the zustand store.
  const statusRef = useRef<ConnectionStatus>('connecting');
  const onStatusChangeRef = useRef(opts.onStatusChange);
  onStatusChangeRef.current = opts.onStatusChange;

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectCountRef = useRef(0);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Resets reconnect backoff only after the socket has stayed open past the
  // server's unauthenticated-accept→close window.
  const stableTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const heartbeatTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  // Last time ANY inbound frame arrived (pong or event), for half-open
  // socket detection in the heartbeat.
  const lastActivityRef = useRef<number>(Date.now());
  const batchRef = useRef<Set<string>>(new Set());
  const batchTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  // NOTE: track active subscriptions + site filters so that after a
  // reconnection we can re-send them. Previously the hook reconnected
  // but the server-side ConnectionManager had no record of the prior
  // subscriptions, so the user's UI stopped receiving events even though
  // the socket showed "online".
  const subscriptionsRef = useRef<Set<string>>(new Set());
  const siteFiltersRef = useRef<string[] | null>(null);

  const updateStatus = useCallback((s: ConnectionStatus) => {
    if (statusRef.current !== s) {
      statusRef.current = s;
      onStatusChangeRef.current?.(s);
    }
  }, []);

  // The lists the messages of this batch make out of date, each once. A controller sync reports every device it saw
  // (device.updated), and each of those messages used to start its own new read of the lists on screen.
  const outOfDateRef = useRef(new Map<string, readonly unknown[]>());
  const readAgainAtRef = useRef(new Map<string, number>());

  // Set while the line is down: events are missed. The app-wide line reads the screen again when it is back.
  const missedRef = useRef(false);
  const caughtUpAtRef = useRef(0);
  const catchUpTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const catchUp = useCallback(() => {
    if (!missedRef.current || opts.dispatchWindowEvents === false) return;
    if (catchUpTimerRef.current) clearTimeout(catchUpTimerRef.current);
    // Nothing to read from. The return of the server starts it again.
    if (useServerReach.getState().awaySince !== null) return;
    const wait = caughtUpAtRef.current + CATCH_UP_REST_MS - Date.now();
    if (wait > 0) {
      catchUpTimerRef.current = setTimeout(catchUp, wait);
      return;
    }
    catchUpTimerRef.current = null;
    // Read without a line: until it opens, events are still missed.
    missedRef.current = wsRef.current?.readyState !== WebSocket.OPEN;
    caughtUpAtRef.current = Date.now();
    void queryClient.invalidateQueries();
    void checkForUpdate();
  }, [queryClient, opts.dispatchWindowEvents]);

  // Process batched messages
  const processBatch = useCallback(() => {
    const messages = Array.from(batchRef.current);
    batchRef.current.clear();

    messages.forEach((msgString) => {
      try {
        const msg: WebSocketMessage = JSON.parse(msgString);
        handleMessage(msg);
      } catch (e) {
        console.error('Failed to parse WebSocket message:', e);
      }
    });
    // A list waits for a later turn while it was read a moment ago, and while a read of it is still running: a new one
    // would throw that away, and with events arriving all the time a slow list would never get to the page.
    const now = Date.now();
    outOfDateRef.current.forEach((queryKey, key) => {
      if (now - (readAgainAtRef.current.get(key) ?? 0) < LIST_REST_MS || queryClient.isFetching({ queryKey }) > 0) return;
      outOfDateRef.current.delete(key);
      readAgainAtRef.current.set(key, now);
      void queryClient.invalidateQueries({ queryKey });
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Handle incoming message
  const handleMessage = useCallback((msg: WebSocketMessage) => {
    opts.onMessage(msg);

    // A secondary, page-scoped socket (dispatchWindowEvents=false) only hands its messages to that page. The app-wide
    // socket gets the same ones: it refreshes the lists and fires the window events, once.
    if (opts.dispatchWindowEvents === false) return;
    const dispatchWindowEvent = (event: Event): void => {
      window.dispatchEvent(event);
    };
    const outOfDate = (queryKey: readonly unknown[]) => outOfDateRef.current.set(JSON.stringify(queryKey), queryKey);

    // Update React Query cache based on message type
    switch (msg.type) {
      case 'pong':
        // Heartbeat response - connection is alive
        break;

      // The server sends no other top-level names: what its event bus publishes arrives wrapped, in the 'event' case.

      // ── Bus-forwarded events (canonical pattern) ──
      // The backend WebSocket forwarder wraps every event bus message
      // as ``{type: "event", event: {event_type, payload, ...}}``.
      // Unwrap and route by the inner ``event_type``. We added
      // ``pbx.sync.*`` here but this is the right home for
      // any future ``<adapter>.<resource>.<action>`` event family.
      case 'event': {
        const inner = (msg as any).event as
          | { event_type?: string; payload?: Record<string, unknown> }
          | undefined;
        const eventType = inner?.event_type ?? '';
        const data = inner?.payload ?? {};

        if (eventType.startsWith('pbx.sync.')) {
          dispatchWindowEvent(
            new CustomEvent('freesdn:pbx-sync', {
              detail: { type: eventType, data },
            }),
          );
          if (eventType === 'pbx.sync.completed' || eventType === 'pbx.sync.failed') {
            void refreshAfterPbxSync(queryClient);
          }
        } else if (eventType.startsWith('camera.alert.')) {
          // NVR smart-detection alert (line-cross/intrusion/tamper/…). The
          // backend ingest task publishes these on the bus; refresh the event
          // lists + unread badge and pop the app-wide toast. The payload
          // already carries {event_type, camera_name, timestamp, camera_id}
          // which CameraEventAlerts/CamerasPage/CameraWall read off the detail.
          outOfDate(['camera-events']);
          outOfDate(['camera-event-count']);
          outOfDate(['camera-events-unack-count']);
          dispatchWindowEvent(
            new CustomEvent('freesdn:camera-event', { detail: data }),
          );
        } else if (eventType.startsWith('camera.status.')) {
          // Camera went online/offline, refresh camera lists so the status
          // badge updates live. Use a DEDICATED event (not freesdn:camera-event)
          // so a benign status change doesn't fire the smart-detection alert
          // toast (whose consumers read data.event_type and would render
          // "unknown") or the wall alert sound.
          outOfDate(['cameras']);
          dispatchWindowEvent(
            new CustomEvent('freesdn:camera-status', {
              detail: {
                ...(data as Record<string, unknown>),
                status: (data as Record<string, unknown>).new_status,
              },
            }),
          );
        } else if (eventType.startsWith('camera.')) {
          // Other camera write events (PTZ, motion-config, …), keep camera
          // lists fresh without a toast.
          outOfDate(['cameras']);
        } else if (eventType.startsWith('nvr.')) {
          // NVR-level events (reboot, status), refresh NVR + camera lists.
          outOfDate(['cameras']);
          outOfDate(['devices']);
        } else {
          // Everything ELSE the bus publishes used to fall off the end of
          // this chain and vanish.
          //
          // The backend publishes ~48 distinct event_type values. Exactly
          // three families were routed: pbx.sync.*, camera.* and nvr.*. So an
          // alert firing, a device being adopted, a staged change being
          // applied, a VLAN or SSID changing, an SLA breach, a VPN peer going
          // down, a fabric distribution finishing -- all of them arrived on a
          // live socket, were unwrapped, matched nothing, and were dropped.
          //
          // The pages built on those events did not know they were stale;
          // they waited on their own refetchInterval instead. Which is why
          // this looked like "the UI is a bit slow to update" rather than a
          // bug: the realtime layer was carrying the news and throwing it
          // away at the last step.
          const invalidate = (...keys: string[]) => {
            for (const key of keys) outOfDate([key]);
          };

          if (eventType.startsWith('alert.')) {
            invalidate(...WITH_ALERTS);
          } else if (eventType.startsWith('notification.')) {
            invalidate('in-app-notifications');
          } else if (eventType === 'device.updated') {
            // Sent for every device in every sync, also without any change. The end of the sync refreshes the rest.
            invalidate('devices');
          } else if (eventType.startsWith('device.')) {
            invalidate(...WITH_DEVICES, 'discovered-hosts');
          } else if (eventType.startsWith('discovery.')) {
            invalidate('discovery', 'discovered-hosts');
          } else if (eventType.startsWith('controller.change.')) {
            // A change staged or applied elsewhere (another operator, another
            // tab, a Fabric run) must move the Pending Changes badge here.
            invalidate('pending-changes', 'controllers');
          } else if (eventType.startsWith('controller.sync.')) {
            // A sync brings in and removes devices, VLANs, Wi-Fi networks and port profiles.
            if (eventType === 'controller.sync.started') invalidate('controllers', 'controller');
            else invalidate(...WITH_A_CONTROLLER, ...ONE_CONTROLLER);
          } else if (eventType.startsWith('controller.')) {
            invalidate('controllers', 'controller');
          } else if (eventType.startsWith('network.vlan.')) {
            invalidate('vlans', 'devices');
          } else if (eventType.startsWith('network.wifi.')) {
            invalidate('wifi-networks');
          } else if (eventType.startsWith('sla.')) {
            invalidate('sla-summary', 'sla-breaches', 'sla-policies');
          } else if (eventType.startsWith('fabric.')) {
            invalidate('fabric-connections', 'fabric-runs');
          } else if (eventType.startsWith('vpn.') || eventType.startsWith('overlay.')) {
            invalidate('vpn', 'vpnConnections', 'vpnReconnectStatus', 'vpnAggregateMetrics', 'site-vpn', 'tailscaleStatus', 'netbirdStatus');
            // The VPN page's messages ("VPN connection down" and so on) go by this name (backend vpn_alerts.py).
            if (typeof data.ws_type === 'string') {
              dispatchWindowEvent(new CustomEvent('freesdn:vpn-event', { detail: { type: data.ws_type, data } }));
            }
          } else if (eventType.startsWith('gateway.')) {
            invalidate('gateways', ...WITH_GATEWAYS);
          } else if (eventType.startsWith('backup.')) {
            invalidate('backups', 'backup-stats', 'backup-schedules', 'storage-locations');
          } else if (eventType.startsWith('omada.event.')) {
            invalidate('controllers');
          } else if (import.meta.env.DEV) {
            // Loud in dev so a NEW event family cannot quietly join the set
            // that gets dropped -- which is exactly how the original three
            // ended up being the only ones handled.
            console.warn('Unrouted bus event family:', eventType);
          }
        }

        // Every bus event also goes out as a generic window event, so a page
        // can subscribe to something specific without this switch having to
        // know about it. Dispatched for routed families too -- routing and
        // observation are different jobs.
        dispatchWindowEvent(
          new CustomEvent('freesdn:bus-event', {
            detail: { type: eventType, data },
          }),
        );
        break;
      }

      case 'connected':
      case 'connection_established':
        // Connection acknowledgment from server - ignore
        break;

      case 'subscribed':
      case 'unsubscribed':
      case 'filters_set':
        // Subscription confirmations - ignore
        break;

      default:
        // Only log truly unknown message types in development
        if (import.meta.env.DEV) {
          console.log('Unknown WebSocket message type:', msg.type);
        }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryClient, opts.onMessage]);

  // One heartbeat, also when the tab comes back to the front: a computer that slept has a dead line it does not know of.
  const beat = useCallback(() => {
    if (wsRef.current?.readyState !== WebSocket.OPEN) return;
    const silent = Date.now() - lastActivityRef.current;
    // Half-open detection: the server answers our ping with 'pong' and
    // pushes events, so ANY inbound frame stamps lastActivity. If we've
    // heard NOTHING for >2.5 heartbeats, the socket is silently dead
    // (laptop sleep, NAT/conntrack idle-drop, WAN flap) while readyState
    // still says OPEN, close it so onclose fires and we reconnect, instead
    // of flapping 'online' on a zombie that never delivers.
    if (silent > opts.heartbeatInterval * 2.5) {
      wsRef.current.close();
      return;
    }
    // The last ping had no answer.
    if (silent > opts.heartbeatInterval * 1.5) void checkServer();
    wsRef.current.send(JSON.stringify({ type: 'ping' }));
  }, [opts.heartbeatInterval]);

  // Start heartbeat
  const startHeartbeat = useCallback(() => {
    if (heartbeatTimerRef.current) {
      clearInterval(heartbeatTimerRef.current);
    }

    lastActivityRef.current = Date.now();
    heartbeatTimerRef.current = setInterval(beat, opts.heartbeatInterval);
  }, [opts.heartbeatInterval, beat]);

  // Connect to WebSocket
  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      return;
    }

    // Check for active session via CSRF cookie (httpOnly access cookie
    // is sent automatically during the WebSocket handshake)
    const hasCsrf = !!getCookie('freesdn_csrf');
    if (!hasCsrf) {
      console.warn('WebSocket: No active session, skipping connection');
      updateStatus('offline');
      return;
    }

    updateStatus('connecting');

    try {
      // httpOnly cookies are sent automatically during the WebSocket
      // HTTP upgrade handshake · no need to send token explicitly.
      const ws = new WebSocket(opts.url);
      wsRef.current = ws;

      ws.onopen = () => {
        updateStatus('online');
        serverAnswered();
        catchUp();
        // Do NOT reset backoff here: the server accept()s the socket BEFORE it
        // verifies auth, so a doomed (expired-cookie) connection fires onopen
        // then 1008-closes ~10s later. Resetting now lets that accept→close
        // cycle defeat exponential backoff and hammer the server forever. Reset
        // only once the socket has stayed open past that window.
        if (stableTimerRef.current) clearTimeout(stableTimerRef.current);
        stableTimerRef.current = setTimeout(() => { reconnectCountRef.current = 0; }, 15000);
        startHeartbeat();

        // Start batch processing
        batchTimerRef.current = setInterval(processBatch, opts.batchInterval);

        // Default subscription firehose, ask the server for every
        // event family the UI knows how to render. The backend's
        // ws_rbac filter narrows this to what the current user is
        // actually allowed to see (e.g. ``audit.*`` is dropped for
        // non-auditors). Without this, every connection starts with
        // ``subscriptions=set()`` and ``_should_receive`` rejects
        // every event, the symptom is "WS shows online but nothing
        // ever updates", which is exactly what the PBX-sync case hit.
        // Any new ``<adapter>.*`` family added to ws_rbac should also
        // be added here so detail pages don't each need to subscribe.
        const defaultSubs = opts.subscriptions ?? DEFAULT_SUBSCRIPTIONS;
        for (const sub of defaultSubs) subscriptionsRef.current.add(sub);
        ws.send(JSON.stringify({
          type: 'subscribe',
          subscriptions: Array.from(subscriptionsRef.current),
        }));
        if (siteFiltersRef.current && siteFiltersRef.current.length > 0) {
          ws.send(JSON.stringify({
            type: 'set_filters',
            site_ids: siteFiltersRef.current,
          }));
        }
      };

      ws.onmessage = (event) => {
        lastActivityRef.current = Date.now();  // half-open watchdog
        // Add to batch instead of processing immediately
        batchRef.current.add(event.data);
      };

      ws.onclose = (event) => {
        if (import.meta.env.DEV) {
          console.log('WebSocket closed:', event.code, event.reason);
        }
        updateStatus('offline');
        cleanup();
        missedRef.current = true;
        void checkServer();

        // Attempt reconnection with exponential backoff
        if (reconnectCountRef.current < opts.reconnectAttempts) {
          const delay = Math.min(
            opts.reconnectInterval * Math.pow(2, reconnectCountRef.current),
            30000 // Max 30 seconds
          );
          const jitter = Math.random() * 3000; // Random jitter 0-3s
          // 1008 (policy violation) = the access cookie was missing/expired at
          // the handshake (e.g. a tab open past the 30-min token TTL). Re-mint it
          // via /auth/refresh BEFORE reconnecting, otherwise we loop
          // accept→1008→reconnect forever and realtime stays dead app-wide. If
          // refresh fails (refresh token also gone), stop and go offline rather
          // than hammer the server.
          const wasAuthClose = event.code === 1008;
          reconnectTimerRef.current = setTimeout(async () => {
            reconnectCountRef.current++;
            if (wasAuthClose) {
              try {
                const ok = await useAuthStore.getState().refreshSession();
                if (!ok) { updateStatus('offline'); return; }
              } catch {
                updateStatus('offline');
                return;
              }
            }
            connect();
          }, delay + jitter);
        }
      };

      ws.onerror = () => {
        // Suppress noisy error log · onclose always fires after onerror
        // and handles the reconnection logic.
      };
    } catch (error) {
      console.error('Failed to connect WebSocket:', error);
      updateStatus('offline');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opts.url, opts.reconnectAttempts, opts.reconnectInterval, opts.batchInterval, startHeartbeat, processBatch, updateStatus, catchUp]);

  // Cleanup function
  const cleanup = useCallback(() => {
    if (stableTimerRef.current) {
      clearTimeout(stableTimerRef.current);
      stableTimerRef.current = null;
    }
    if (heartbeatTimerRef.current) {
      clearInterval(heartbeatTimerRef.current);
      heartbeatTimerRef.current = null;
    }
    if (batchTimerRef.current) {
      clearInterval(batchTimerRef.current);
      batchTimerRef.current = null;
    }
  }, []);

  // Disconnect
  const disconnect = useCallback(() => {
    cleanup();
    if (reconnectTimerRef.current) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
    if (wsRef.current) {
      // Closed on purpose: it must not connect again by itself. Each visit to a page with a line of its own left one more.
      wsRef.current.onclose = null;
      wsRef.current.close();
      wsRef.current = null;
      updateStatus('offline');
    }
  }, [cleanup, updateStatus]);

  /** Connects without the waiting time that has grown with every try. */
  const reconnectNow = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;
    if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
    reconnectTimerRef.current = null;
    reconnectCountRef.current = 0;
    if (wsRef.current) {
      // A try that still hangs must not start one more when it ends.
      wsRef.current.onclose = null;
      wsRef.current.close();
    }
    missedRef.current = true;
    connect();
    if (catchUpTimerRef.current) clearTimeout(catchUpTimerRef.current);
    catchUpTimerRef.current = setTimeout(catchUp, LINE_OPENS_WITHIN_MS);
  }, [connect, catchUp]);

  useEffect(() => {
    if (isDemoMode || !opts.enabled) return;
    const stopReach = useServerReach.subscribe((now, before) => {
      if (now.returns === before.returns) return;
      caughtUpAtRef.current = Math.min(caughtUpAtRef.current, Date.now() - CATCH_UP_REST_MS + RETURN_REST_MS);
      reconnectNow();
    });
    const onFront = () => {
      if (document.hidden) return;
      if (wsRef.current?.readyState === WebSocket.OPEN) beat();
      else if (reconnectTimerRef.current) reconnectNow();
    };
    document.addEventListener('visibilitychange', onFront);
    window.addEventListener('online', onFront);
    return () => {
      stopReach();
      document.removeEventListener('visibilitychange', onFront);
      window.removeEventListener('online', onFront);
      if (catchUpTimerRef.current) clearTimeout(catchUpTimerRef.current);
    };
  }, [opts.enabled, reconnectNow, beat]);

  // Send message
  //
  // NOTE: tracks subscribe / unsubscribe / set_filters payloads so the
  // hook can replay them after a reconnection (see ``ws.onopen``). The
  // tracking happens even if the socket isn't currently open, that way
  // a caller who subscribes during the offline window will get their
  // subscription installed as soon as the socket comes back.
  const send = useCallback((message: Record<string, unknown>) => {
    const type = message.type as string | undefined;
    if (type === 'subscribe' && Array.isArray(message.subscriptions)) {
      for (const sub of message.subscriptions as unknown[]) {
        if (typeof sub === 'string') subscriptionsRef.current.add(sub);
      }
    } else if (type === 'unsubscribe' && Array.isArray(message.subscriptions)) {
      for (const sub of message.subscriptions as unknown[]) {
        if (typeof sub === 'string') subscriptionsRef.current.delete(sub);
      }
    } else if (type === 'set_filters') {
      const siteIds = message.site_ids;
      siteFiltersRef.current = Array.isArray(siteIds) ? (siteIds as string[]) : null;
    }
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(message));
    }
  }, []);

  // Connect on mount (if enabled), cleanup on unmount
  useEffect(() => {
    if (isDemoMode) {
      updateStatus(opts.enabled ? 'online' : 'offline');
      return () => {
        disconnect();
      };
    }

    if (opts.enabled) {
      connect();
    } else {
      // When not enabled, set status to offline and disconnect
      updateStatus('offline');
      disconnect();
    }

    return () => {
      disconnect();
    };
  }, [opts.enabled, connect, disconnect, updateStatus]);

  return {
    connect,
    disconnect,
    send,
  };
}

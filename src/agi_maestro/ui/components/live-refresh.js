/**
 * Visibility-aware polling and SSE event stream coordinator (docs/gui-design.md, ADR 0018).
 *
 * - Stops polling immediately when document.visibilityState is hidden and when leaving the screen.
 * - Restarts polling and refreshes when the tab becomes visible again.
 * - Optional SSE event bus subscription (GET /api/v1/events) triggers instant updates on job/notification
 *   events while falling back to 5-second polling if the stream is unavailable.
 */

import { ApiError, openEventStream } from "../api.js";

export const DEFAULT_POLL_MS = 5000;

/**
 * Create a shared Engine event stream bus owned by the shell.
 * Opens at most one stream while the tab is visible and closes it when hidden or destroyed.
 */
export function createEventBus() {
  const listeners = new Set();
  const connectionListeners = new Set();
  let controller = null;
  let reconnectTimer = null;
  let connected = false;
  let destroyed = false;

  function setConnected(next) {
    const value = Boolean(next);
    if (connected === value) {
      return;
    }
    connected = value;
    for (const listener of connectionListeners) {
      listener(connected);
    }
  }

  function clearReconnect() {
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function stopStream() {
    clearReconnect();
    setConnected(false);
    if (controller) {
      controller.abort();
      controller = null;
    }
  }

  function scheduleReconnect() {
    clearReconnect();
    if (destroyed || document.visibilityState !== "visible") {
      return;
    }
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = null;
      startStream();
    }, DEFAULT_POLL_MS);
  }

  function startStream() {
    if (destroyed || controller || document.visibilityState !== "visible") {
      return;
    }
    const nextController = new AbortController();
    controller = nextController;

    openEventStream({
      signal: nextController.signal,
      onOpen: () => {
        if (!destroyed && controller === nextController) {
          setConnected(true);
        }
      },
      onEvent: (frame) => {
        if (destroyed) {
          return;
        }
        for (const listener of listeners) {
          listener(frame);
        }
      },
      onClose: () => {
        if (controller === nextController) {
          controller = null;
          setConnected(false);
          scheduleReconnect();
        }
      },
    }).catch((error) => {
      if (controller === nextController) {
        controller = null;
        setConnected(false);
      }
      if (destroyed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      scheduleReconnect();
    });
  }

  function onVisibilityChange() {
    if (destroyed) {
      return;
    }
    if (document.visibilityState === "visible") {
      startStream();
    } else {
      stopStream();
    }
  }

  document.addEventListener("visibilitychange", onVisibilityChange);
  startStream();

  return {
    isConnected() {
      return connected;
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    onConnectionChange(listener) {
      connectionListeners.add(listener);
      return () => connectionListeners.delete(listener);
    },
    reconnect() {
      stopStream();
      startStream();
    },
    destroy() {
      destroyed = true;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      stopStream();
      listeners.clear();
      connectionListeners.clear();
    },
  };
}

/**
 * Manage a screen's visibility-aware 5-second polling and optional event-stream refresh.
 *
 * When subscribed to an event bus, the 5-second poll timer runs only while the SSE stream
 * is not connected and stops automatically as soon as the stream opens.
 *
 * @param {(reason: "poll"|"event"|"visible") => void} onRefresh what to read again, and why: a read that is still
 *   running is left alone by all three; an event, or a page that was hidden, asks for one more read after it
 * @param {{
 *   intervalMs?: number,
 *   eventBus?: {
 *     isConnected: () => boolean,
 *     subscribe: (fn: (frame: any) => void) => () => void,
 *     onConnectionChange?: (fn: (connected: boolean) => void) => () => void,
 *   }|null,
 *   eventTypes?: string[],
 *   streamOnlyWhenConnected?: boolean,
 * }} [options]
 * @returns {{destroy: () => void}}
 */
export function createLiveRefresh(onRefresh, options = {}) {
  const intervalMs = typeof options.intervalMs === "number" ? options.intervalMs : DEFAULT_POLL_MS;
  const eventTypes = Array.isArray(options.eventTypes) ? new Set(options.eventTypes) : null;
  const bus = options.eventBus || null;
  const hasStreamSubscription = Boolean(bus && eventTypes && eventTypes.size > 0);
  const streamOnlyWhenConnected = hasStreamSubscription && options.streamOnlyWhenConnected !== false;

  let timer = null;
  let debounceTimer = null;
  let destroyed = false;

  function stopTimer() {
    if (timer !== null) {
      window.clearInterval(timer);
      timer = null;
    }
  }

  function startTimer() {
    stopTimer();
    if (destroyed || document.visibilityState !== "visible") {
      return;
    }
    if (streamOnlyWhenConnected && bus && bus.isConnected()) {
      return;
    }
    timer = window.setInterval(() => {
      if (destroyed || document.visibilityState !== "visible") {
        stopTimer();
        return;
      }
      if (streamOnlyWhenConnected && bus && bus.isConnected()) {
        stopTimer();
        return;
      }
      onRefresh("poll");
    }, intervalMs);
  }

  function syncTimer() {
    if (destroyed || document.visibilityState !== "visible") {
      stopTimer();
      return;
    }
    if (streamOnlyWhenConnected && bus && bus.isConnected()) {
      stopTimer();
      return;
    }
    if (timer === null) {
      startTimer();
    }
  }

  function scheduleEventRefresh() {
    if (destroyed || document.visibilityState !== "visible" || debounceTimer !== null) {
      return;
    }
    debounceTimer = window.setTimeout(() => {
      debounceTimer = null;
      if (!destroyed && document.visibilityState === "visible") {
        onRefresh("event");
      }
    }, 250);
  }

  let unsubBus = null;
  if (hasStreamSubscription) {
    unsubBus = bus.subscribe((frame) => {
      if (frame && eventTypes.has(frame.event)) {
        scheduleEventRefresh();
      }
    });
  }

  let unsubConn = null;
  if (streamOnlyWhenConnected && typeof bus.onConnectionChange === "function") {
    unsubConn = bus.onConnectionChange((isConnected) => {
      if (destroyed) {
        return;
      }
      if (isConnected) {
        stopTimer();
      } else {
        syncTimer();
      }
    });
  }

  function onVisibilityChange() {
    if (destroyed) {
      return;
    }
    if (document.visibilityState === "visible") {
      onRefresh("visible");
      syncTimer();
    } else {
      stopTimer();
    }
  }

  document.addEventListener("visibilitychange", onVisibilityChange);
  syncTimer();

  return {
    destroy() {
      destroyed = true;
      stopTimer();
      if (debounceTimer !== null) {
        window.clearTimeout(debounceTimer);
        debounceTimer = null;
      }
      document.removeEventListener("visibilitychange", onVisibilityChange);
      if (typeof unsubBus === "function") {
        unsubBus();
        unsubBus = null;
      }
      if (typeof unsubConn === "function") {
        unsubConn();
        unsubConn = null;
      }
    },
  };
}

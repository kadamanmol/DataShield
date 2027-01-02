"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, type Page } from "@/lib/api";

interface Loaded<T> {
  orgId: string;
  items: T[];
  nextCursor: string | null;
}

/** Add a page to the rows already loaded. A row that comes again is kept once, in its newer form. */
export function mergePage<T>(items: T[], page: T[], idOf: (item: T) => string): T[] {
  const ids = new Set(page.map(idOf));
  return [...items.filter((i) => !ids.has(idOf(i))), ...page];
}

/**
 * One of an organization's lists, loaded a page at a time. Pass functions that keep their
 * identity (defined outside the component).
 *
 * - items: null until the first page is in; kept when a later page or a reload fails.
 * - loadError: the first page, or a reload, failed. moreError: the next page failed.
 * - reload(): reads the list again from the start, as far as it was loaded, and swaps it in.
 * - Answers for another organization, an older reload or an unmounted page are dropped.
 */
export function usePagedList<T>(
  orgId: string,
  fetchPage: (orgId: string, signal?: AbortSignal, cursor?: string | null) => Promise<Page<T>>,
  idOf: (item: T) => string,
  messageFor: (err: unknown) => string,
) {
  const [loaded, setLoaded] = useState<Loaded<T> | null>(null);
  const [error, setError] = useState<{ orgId: string; message: string; more: boolean } | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const loadKey = `${orgId}|${reloadKey}`;
  const [settledKey, setSettledKey] = useState<string | null>(null);
  const loading = settledKey !== loadKey;
  const moreRequest = useRef<AbortController | null>(null);

  const current = loaded?.orgId === orgId ? loaded : null;
  const currentError = error?.orgId === orgId ? error : null;
  const shown = useRef(0);
  useEffect(() => {
    shown.current = current?.items.length ?? 0;
  });

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    const wanted = shown.current;

    async function load() {
      let items: T[] = [];
      let cursor: string | null = null;
      do {
        const page: Page<T> = await fetchPage(orgId, signal, cursor);
        if (signal.aborted) return;
        items = mergePage(items, page.items, idOf);
        cursor = page.nextCursor;
      } while (cursor && items.length < wanted);
      setLoaded({ orgId, items, nextCursor: cursor });
      setError(null);
      setSettledKey(loadKey);
    }

    load().catch((err: unknown) => {
      if (signal.aborted) return;
      setSettledKey(loadKey);
      if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
      setError({ orgId, message: messageFor(err), more: false });
    });
    return () => {
      controller.abort();
      moreRequest.current?.abort();
      moreRequest.current = null;
      setLoadingMore(false);
    };
  }, [orgId, loadKey, fetchPage, idOf, messageFor]);

  const nextCursor = current?.nextCursor ?? null;

  const loadMore = useCallback(() => {
    // One request at a time; a reload replaces the cursor, so wait for it.
    if (!nextCursor || loading || moreRequest.current) return;
    const controller = new AbortController();
    moreRequest.current = controller;
    setLoadingMore(true);
    setError(null);
    fetchPage(orgId, controller.signal, nextCursor)
      .then((page) => {
        if (controller.signal.aborted) return;
        setLoaded((prev) =>
          prev && { ...prev, items: mergePage(prev.items, page.items, idOf), nextCursor: page.nextCursor },
        );
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        if (err instanceof ApiError && err.status === 422) {
          // The server no longer takes this cursor (its secret changed): get a fresh one.
          setReloadKey((k) => k + 1);
          return;
        }
        setError({ orgId, message: messageFor(err), more: true });
      })
      .finally(() => {
        if (controller.signal.aborted) return;
        moreRequest.current = null;
        setLoadingMore(false);
      });
  }, [orgId, nextCursor, loading, fetchPage, idOf, messageFor]);

  const reload = useCallback(() => {
    setError(null);
    setReloadKey((k) => k + 1);
  }, []);

  /** Change the loaded rows in place, e.g. after a save. */
  const update = useCallback((change: (items: T[]) => T[]) => {
    setLoaded((prev) => prev && { ...prev, items: change(prev.items) });
  }, []);

  return {
    items: current?.items ?? null,
    hasMore: nextCursor !== null,
    loadError: currentError && !currentError.more ? currentError.message : null,
    loadingMore: loadingMore || loading, // no next page during a reload: it replaces the cursor
    moreError: currentError?.more ? currentError.message : null,
    loadMore,
    reload,
    update,
  };
}

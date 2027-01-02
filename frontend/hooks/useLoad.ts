"use client";

import { useCallback, useEffect, useState } from "react";

import { ApiError } from "@/lib/api";

type Fetcher<T> = (signal: AbortSignal) => Promise<T>;
type Settled<T> = { fetcher: Fetcher<T>; attempt: number } & ({ data: T } | { error: string });

export function loadErrorText(err: unknown): string {
  return err instanceof ApiError ? err.message : "Something went wrong. Please try again.";
}

/**
 * Loads one thing, again whenever `fetcher` changes (keep it stable with useCallback). Answers to
 * an older fetcher, and after the page is gone, are dropped. A reload keeps the data on screen.
 */
export function useLoad<T>(fetcher: Fetcher<T>): {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
} {
  const [settled, setSettled] = useState<Settled<T> | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    fetcher(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setSettled({ fetcher, attempt, data });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setSettled({ fetcher, attempt, error: loadErrorText(err) });
      });
    return () => controller.abort();
  }, [fetcher, attempt]);

  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const current = settled?.fetcher === fetcher ? settled : null;
  const loading = current === null || current.attempt !== attempt;
  return {
    data: current && "data" in current ? current.data : null,
    error: current && "error" in current && !loading ? current.error : null,
    loading,
    reload,
  };
}

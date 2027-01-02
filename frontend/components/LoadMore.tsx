"use client";

import { useEffect, useRef, useState } from "react";

interface Props {
  /** What the rows are, in the plural: "devices". */
  noun: string;
  count: number;
  hasMore: boolean;
  loading: boolean;
  error: string | null;
  onLoadMore: () => void;
}

/** Under a paged list: says that there are more rows than shown, and loads the next ones. */
export function LoadMore({ noun, count, hasMore, loading, error, onLoadMore }: Props) {
  const textRef = useRef<HTMLParagraphElement>(null);
  const [used, setUsed] = useState(false);

  // The button goes away with the last page: keep keyboard focus here instead of losing it.
  useEffect(() => {
    if (used && !hasMore && document.activeElement === document.body) textRef.current?.focus();
  }, [used, hasMore]);

  if (!hasMore && !used) return null;

  return (
    <div>
      <p className="muted small" role="status" tabIndex={-1} ref={textRef}>
        {hasMore ? `Showing ${count} ${noun}. There are more.` : `Showing all ${count} ${noun}.`}
      </p>
      {error && (
        <p className="alert alert-error" role="alert">
          Couldn&apos;t load more {noun}: {error}
        </p>
      )}
      {hasMore && (
        <button
          type="button"
          className="button"
          aria-disabled={loading || undefined} // not `disabled`, which would drop keyboard focus
          onClick={() => {
            if (loading) return;
            setUsed(true);
            onLoadMore();
          }}
        >
          {loading ? "Loading more…" : error ? "Try again" : `Load more ${noun}`}
        </button>
      )}
    </div>
  );
}

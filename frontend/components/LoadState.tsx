/** What a page shows until its data is in: loading, or what went wrong and a way to try again. */
export function LoadState({ what, error, onRetry }: { what: string; error: string | null; onRetry: () => void }) {
  if (error === null) {
    return (
      <p className="card muted" role="status">
        Loading {what}…
      </p>
    );
  }
  return (
    <div className="alert alert-error" role="alert">
      <p>
        Couldn&apos;t load {what}: {error}
      </p>
      <button type="button" className="button button-small" onClick={onRetry}>
        Try again
      </button>
    </div>
  );
}

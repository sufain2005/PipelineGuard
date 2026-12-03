'use client';

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="mx-auto max-w-2xl px-4 py-16">
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-6">
        <h1 className="text-xl font-bold text-rose-200">Something went wrong</h1>
        <p className="mt-2 text-sm text-rose-100/90">
          PipelineGuard encountered a safe error while loading this view. Sensitive details are hidden.
        </p>
        {error.digest && (
          <p className="mt-2 text-xs text-rose-300">Reference ID: {error.digest}</p>
        )}
        <button
          type="button"
          onClick={reset}
          className="mt-4 min-h-[44px] rounded-lg bg-rose-600 px-4 text-sm font-semibold text-white hover:bg-rose-500"
        >
          Try again
        </button>
      </div>
    </div>
  );
}

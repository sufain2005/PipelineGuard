export default function Loading() {
  return (
    <div className="mx-auto max-w-7xl px-4 py-8" role="status" aria-label="Loading PipelineGuard">
      <div className="h-8 w-56 animate-pulse rounded-lg bg-slate-800" />
      <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[1, 2, 3, 4].map((n) => (
          <div key={n} className="h-28 animate-pulse rounded-xl border border-slate-800 bg-slate-900/70" />
        ))}
      </div>
      <div className="mt-6 h-64 animate-pulse rounded-xl border border-slate-800 bg-slate-900/70" />
    </div>
  );
}

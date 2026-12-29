export function OverviewPage() {
  return (
    <section aria-labelledby="overview-heading">
      <h1 id="overview-heading" className="text-2xl font-semibold">
        Overview
      </h1>
      <p className="mt-2 text-slate-600">
        Review the change, control the execution, verify the outcome.
      </p>
      <div className="mt-6 rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center">
        <h2 className="font-medium">No dashboard data yet</h2>
        <p className="mt-1 text-sm text-slate-600">
          Agent activity and approvals are not implemented in this foundation release.
        </p>
      </div>
    </section>
  );
}

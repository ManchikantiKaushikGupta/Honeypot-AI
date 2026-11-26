import { Suspense } from "react";
import { SessionsExplorerView } from "@/components/sessions/sessions-explorer-view";
import { TableSkeleton } from "@/components/dashboard/state-panels";

export default function SessionsPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={6} />}>
      <SessionsExplorerView />
    </Suspense>
  );
}

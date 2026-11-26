import { Suspense } from "react";
import { IntelligenceView } from "@/components/cti/intelligence-view";
import { TableSkeleton } from "@/components/dashboard/state-panels";

export default function IntelligencePage() {
  return (
    <Suspense fallback={<TableSkeleton rows={6} />}>
      <IntelligenceView />
    </Suspense>
  );
}

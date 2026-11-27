import { cn } from "@/lib/utils";

export function HoneypotBrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
      className={cn("size-6 shrink-0", className)}
    >
      <rect x="2" y="3" width="4" height="4" rx="0.6" />
      <rect x="8" y="3" width="4" height="4" rx="0.6" />
      <rect x="14" y="3" width="4" height="4" rx="0.6" />
      <rect x="5" y="9" width="4" height="4" rx="0.6" />
      <rect x="11" y="9" width="4" height="4" rx="0.6" />
      <rect x="17" y="9" width="4" height="4" rx="0.6" />
      <rect x="2" y="15" width="4" height="4" rx="0.6" />
      <rect x="8" y="15" width="4" height="4" rx="0.6" />
      <rect x="14" y="15" width="4" height="4" rx="0.6" />
    </svg>
  );
}

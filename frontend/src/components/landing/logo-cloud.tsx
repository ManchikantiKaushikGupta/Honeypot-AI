import {
  Brain,
  Container,
  Cpu,
  Database,
  Lock,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";

const ECOSYSTEM_LOGOS = [
  { name: "MITRE ATT&CK", icon: ShieldCheck },
  { name: "FastAPI", icon: Zap },
  { name: "LM Studio", icon: Cpu },
  { name: "ChromaDB", icon: Brain },
  { name: "SQLite", icon: Database },
  { name: "AsyncSSH", icon: Terminal },
  { name: "Scikit-learn", icon: Lock },
  { name: "Docker", icon: Container },
];

export function LogoCloud() {
  return (
    <div
      aria-label="Core security and AI architecture stack"
      className="relative overflow-hidden py-5"
      style={{
        maskImage:
          "linear-gradient(to right, transparent, black 12%, black 88%, transparent)",
        WebkitMaskImage:
          "linear-gradient(to right, transparent, black 12%, black 88%, transparent)",
      }}
    >
      <div className="landing-marquee flex w-max items-center gap-14">
        {[...ECOSYSTEM_LOGOS, ...ECOSYSTEM_LOGOS].map((item, idx) => {
          const Icon = item.icon;
          return (
            <div
              key={`${item.name}-${idx}`}
              className="flex shrink-0 items-center gap-3 text-muted-foreground/75 transition-colors duration-200 hover:text-foreground"
            >
              <Icon className="size-5 shrink-0" />
              <span className="font-heading text-base font-medium tracking-tight whitespace-nowrap">
                {item.name}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

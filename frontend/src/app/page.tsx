import { LandingHeader } from "@/components/landing/landing-header";
import { HeroSection } from "@/components/landing/hero-section";
import { LogoCloud } from "@/components/landing/logo-cloud";

export default function HomePage() {
  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <LandingHeader />
      <main className="flex flex-1 grow flex-col overflow-hidden">
        <HeroSection />
        <section className="relative z-30 mx-auto w-full max-w-6xl bg-background px-6 pt-10 pb-20 md:px-10">
          <h2 className="font-heading mb-7 text-center text-2xl font-medium tracking-tight text-foreground sm:text-3xl md:text-4xl">
            <span className="text-muted-foreground">
              Powered by open intelligence.
            </span>
            <br />
            <span className="font-semibold">
              Built on a proven security stack.
            </span>
          </h2>
          <LogoCloud />
        </section>
      </main>
    </div>
  );
}

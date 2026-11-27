import { LandingHeader } from "@/components/landing/landing-header";
import { HeroSection } from "@/components/landing/hero-section";
import { FooterLogoSection } from "@/components/landing/footer-logo-section";

export default function HomePage() {
  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <LandingHeader />
      <main className="flex flex-1 grow flex-col overflow-hidden">
        <HeroSection />
        <FooterLogoSection />
      </main>
    </div>
  );
}

import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { TooltipProvider } from "@/components/ui/tooltip";
import { SocProvider } from "@/components/layout/soc-provider";
import { AppShell } from "@/components/app-shell";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "HONEYPOT AI — Cyber Deception Platform",
  description:
    "Self-Evolving AI Honeypot Security Operations Center for live attacker telemetry, MITRE ATT&CK analytics, CTI extraction, and RAG memory.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrainsMono.variable} dark`}
      suppressHydrationWarning
    >
      <body className="min-h-screen overscroll-none bg-background font-sans text-foreground">
        <TooltipProvider delay={80}>
          <SocProvider>
            <AppShell>{children}</AppShell>
          </SocProvider>
        </TooltipProvider>
      </body>
    </html>
  );
}

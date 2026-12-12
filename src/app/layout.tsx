import type { Metadata, Viewport } from "next";
import { getEnv } from "@/lib/config/env";
import "./globals.css";

const TITLE = "BlastRadius — Compositional Multi-MCP Attack Simulator & Min-Cut Oversight";
const DESCRIPTION =
  "Detect cross-server Lethal Trifecta exfiltration paths in MCP stacks, compute exact Min-Cut human checkpoints, and prove containment with Sandcovery canary simulations.";

function resolveMetadataBase(): URL {
  const vercelHost = process.env.VERCEL_PROJECT_PRODUCTION_URL?.trim();
  const candidate = vercelHost ? `https://${vercelHost}` : getEnv().publicAppUrl;
  try {
    return new URL(candidate);
  } catch {
    return new URL("http://localhost:3000");
  }
}

export const metadata: Metadata = {
  metadataBase: resolveMetadataBase(),
  title: { default: TITLE, template: "%s · BlastRadius" },
  description: DESCRIPTION,
  applicationName: "BlastRadius",
  keywords: [
    "MCP",
    "Model Context Protocol",
    "Lethal Trifecta",
    "prompt injection",
    "AI agent security",
    "human oversight",
    "min-cut",
  ],
  openGraph: {
    type: "website",
    siteName: "BlastRadius",
    title: TITLE,
    description: DESCRIPTION,
    url: "/",
    locale: "en_US",
  },
  twitter: {
    card: "summary",
    title: TITLE,
    description: DESCRIPTION,
  },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = {
  themeColor: "#0b0f17",
  colorScheme: "dark",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen antialiased selection:bg-rose-500/30 selection:text-rose-100">
        {children}
      </body>
    </html>
  );
}

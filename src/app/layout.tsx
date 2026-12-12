import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "BlastRadius — Compositional Multi-MCP Attack Simulator & Min-Cut Oversight",
  description:
    "Detect cross-server Lethal Trifecta exfiltration paths in MCP stacks, compute exact Min-Cut human checkpoints, and prove containment with Sandcovery canary simulations.",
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

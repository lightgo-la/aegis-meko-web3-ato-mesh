import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-sans",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "AEGIS-MEKO | Web3 Multi-Agent ATO Defense & Pre-Sign Firewall",
  description:
    "Autonomous 5-agent Web3 Account Takeover & wallet-drainer defense powered by Rust (Axum), PostgreSQL In-Context SQL, Meko Dual-Datapack self-learning memory, EIP-1193 Pre-Sign RPC Firewall, and Multi-LLM engines.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="min-h-screen font-sans text-slate-900 antialiased selection:bg-indigo-100 selection:text-indigo-900">
        {children}
      </body>
    </html>
  );
}

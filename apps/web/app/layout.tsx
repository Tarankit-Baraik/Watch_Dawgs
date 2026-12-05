import type { Metadata } from "next";
import Link from "next/link";
import { ActorPicker } from "@/components/ui";
import "./globals.css";

export const metadata: Metadata = {
  title: "Watch_Dawgs",
  description: "Deterministic vulnerability triage and remediation planning",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header>
          <Link href="/" className="brand">
            Watch_Dawgs
          </Link>
          <nav aria-label="Main">
            <Link href="/">Overview</Link>
            <Link href="/findings">Findings</Link>
            <Link href="/tickets">Tickets</Link>
            <Link href="/audit">Audit log</Link>
            <Link href="/about">Data &amp; methodology</Link>
          </nav>
          <ActorPicker />
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}

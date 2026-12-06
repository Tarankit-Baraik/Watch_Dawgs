import type { Metadata } from "next";
import { Sidebar, ThemeToggle, TopBar } from "@/components/ui";
import "./globals.css";

export const metadata: Metadata = {
  title: "Watch_Dawgs · Vulnerability triage",
  description: "Explainable vulnerability triage, upgrade planning and remediation tracking for software bills of materials",
};

// Set theme and sidebar width before first paint so a saved choice never flashes. Home always opens with the sidebar minimized.
const BOOT = `try{var d=document.documentElement,t=localStorage.getItem("watch-dawgs-theme")||(matchMedia("(prefers-color-scheme: light)").matches?"light":"dark");d.dataset.theme=t;if(location.pathname==="/"||localStorage.getItem("watch-dawgs-sidebar")==="collapsed")d.dataset.sidebar="collapsed"}catch(e){document.documentElement.dataset.theme="dark"}`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-scroll-behavior="smooth" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: BOOT }} />
      </head>
      <body>
        <Sidebar />
        <main className="main">
          <TopBar />
          <div className="page">{children}</div>
        </main>
        <ThemeToggle />
      </body>
    </html>
  );
}

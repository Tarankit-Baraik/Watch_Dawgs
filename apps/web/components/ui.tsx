"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { ACTOR_EVENT, ApiError, BAND_INFO, BANDS, FRIENDLY_ERRORS, api, getActor, setActor, type Band, type User } from "@/lib/api";

/* ---------------- icons (stroke, 1.6px) ---------------- */

const PATHS: Record<string, string> = {
  home: "M3 11.5 12 4l9 7.5M5.5 10v9.5h13V10",
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  upload: "M12 16V4m0 0-4.5 4.5M12 4l4.5 4.5M4 15v4.5h16V15",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  layers: "M12 3 3 8l9 5 9-5-9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5",
  ticket: "M4 7h16v3a2 2 0 0 0 0 4v3H4v-3a2 2 0 0 0 0-4zM14 7v10",
  log: "M7 3h10l3 3v15H4V3h3zM8 9h8M8 13h8M8 17h5",
  book: "M4 5a2 2 0 0 1 2-2h14v16H6a2 2 0 0 0-2 2zM4 5v16M8 7h8",
  sun: "M12 4V2m0 20v-2m8-8h2M2 12h2m13.66-5.66 1.41-1.41M4.93 19.07l1.41-1.41m0-11.32L4.93 4.93m14.14 14.14-1.41-1.41M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z",
  moon: "M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z",
  sparkle: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 17l.7 1.8 1.8.7-1.8.7L19 22l-.7-1.8-1.8-.7 1.8-.7z",
  check: "M5 12.5 10 17.5 19.5 7",
  shield: "M12 3 4.5 6v6c0 4.5 3.2 7.8 7.5 9 4.3-1.2 7.5-4.5 7.5-9V6zM9 12l2 2 4-4",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01",
  alert: "M12 4 2.5 20h19zM12 10v4.5M12 17.5h.01",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4",
  arrow: "M5 12h14m-5-5 5 5-5 5",
  lock: "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z",
  file: "M14 3H6v18h12V7zM14 3v4h4",
  user: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0",
  panel: "M4 5h16v14H4zM9.5 5v14",
  down: "M6 9l6 6 6-6",
  updown: "M8 9.5 12 5.5l4 4M8 14.5l4 4 4-4",
  slash: "M15 4 9 20",
};

export function Icon({ name, size = 18 }: { name: keyof typeof PATHS | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={PATHS[name] ?? PATHS.info} />
    </svg>
  );
}

/* ---------------- data loading & errors ---------------- */

/** GET a JSON resource; `path` null means "not yet". */
export function useLoad<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(false);
  const reload = useCallback(async () => {
    if (!path) return;
    setLoading(true);
    try {
      setData(await api<T>(path));
      setError(null);
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  }, [path]);
  useEffect(() => {
    reload();
  }, [reload]);
  return { data, error, loading, reload };
}

/** Error code + one plain-language line; the raw server message stays available for technical users. */
export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const e = error instanceof ApiError ? error : null;
  const code = e?.code ?? "error";
  const message = typeof error === "string" ? error : (error as Error).message;
  return (
    <div className="error" role="alert">
      <span className="code">
        {code}
        {e?.status ? ` · HTTP ${e.status}` : ""}
      </span>
      <span>{FRIENDLY_ERRORS[code] ?? message}</span>
      {FRIENDLY_ERRORS[code] && message && (
        <details>
          <summary>Technical detail</summary>
          <span className="mono">{message}</span>
        </details>
      )}
    </div>
  );
}

/* ---------------- identity ---------------- */

export function useActor() {
  const [actor, set] = useState("");
  useEffect(() => {
    const sync = () => set(getActor());
    sync();
    window.addEventListener(ACTOR_EVENT, sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener(ACTOR_EVENT, sync);
      window.removeEventListener("storage", sync);
    };
  }, []);
  return actor;
}

const AVATARS: Record<string, string> = { analyst: "/avatars/analyst.jpg", approver: "/avatars/approver.jpg", admin: "/avatars/approver.jpg" };
const ROLE_TEXT: Record<string, string> = {
  analyst: "Analyst · triage and raise tickets",
  approver: "Approver · approve fixes, accept risk",
  admin: "Admin · all actions",
};

function Avatar({ user }: { user?: User | null }) {
  if (!user) {
    return (
      <span className="avatar">
        <Icon name="user" size={16} />
      </span>
    );
  }
  return <img className="avatar" src={AVATARS[user.role] ?? AVATARS.analyst} alt={`${user.username} (${user.role})`} />;
}

let usersOnce: Promise<User[]> | null = null;

/** Seeded users, fetched once per page load and shared by every caller (the list does not change at runtime). */
export function useUsers() {
  const [data, setData] = useState<User[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    (usersOnce ??= api<User[]>("/api/v1/users")).then(setData, (e) => {
      usersOnce = null; // let the next mount retry
      setError(e);
    });
  }, []);
  return { data, error };
}

/** The selected profile, resolved against the seeded users. */
function useMe() {
  const actor = useActor();
  const users = useUsers();
  return { actor, users, me: users.data?.find((u) => u.username === actor) ?? null };
}

function ProfileMenu() {
  const { actor, users, me } = useMe();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onClick = (e: MouseEvent) => ref.current?.contains(e.target as Node) || setOpen(false);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", onClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  const pick = (name: string) => {
    setActor(name);
    setOpen(false);
  };
  return (
    <div className="profile" ref={ref}>
      <span className="kicker" style={{ paddingLeft: 10 }}>
        Working as
      </span>
      <button
        type="button"
        className="profile-btn"
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        disabled={!!users.error}
        title={me ? `${me.username} · ${ROLE_TEXT[me.role]}` : "Select a profile"}
      >
        <Avatar user={me} />
        <span className="profile-text">
          <b>{me?.username ?? (users.error ? "Profiles unavailable" : "Select a profile")}</b>
          <small>{me ? ROLE_TEXT[me.role] : users.error ? "Service offline" : "Needed to upload, ticket and explain"}</small>
        </span>
        <Icon name="updown" size={16} />
      </button>
      {open && (
        <ul className="menu" role="listbox" aria-label="Profiles">
          {users.data?.map((u) => (
            <li key={u.username} role="option" aria-selected={u.username === actor}>
              <button type="button" onClick={() => pick(u.username)}>
                <Avatar user={u} />
                {u.username}
                <small>{u.role}</small>
              </button>
            </li>
          ))}
          {actor && (
            <>
              <li className="menu-sep" role="presentation" />
              <li role="option" aria-selected={false}>
                <button type="button" onClick={() => pick("")}>
                  Clear profile
                </button>
              </li>
            </>
          )}
        </ul>
      )}
    </div>
  );
}

/* ---------------- shell ---------------- */

const NAV: { group: string; items: { href: string; label: string; icon: string }[] }[] = [
  { group: "", items: [{ href: "/", label: "Home", icon: "home" }] },
  {
    group: "Workspace",
    items: [
      { href: "/overview", label: "Overview", icon: "grid" },
      { href: "/upload", label: "Upload SBOM", icon: "upload" },
      { href: "/findings", label: "Findings", icon: "list" },
      { href: "/plans", label: "Upgrade plans", icon: "layers" },
      { href: "/tickets", label: "Tickets", icon: "ticket" },
    ],
  },
  {
    group: "Governance",
    items: [
      { href: "/audit", label: "Audit log", icon: "log" },
      { href: "/about", label: "Data & methodology", icon: "book" },
    ],
  },
];

export function Sidebar() {
  const path = usePathname();
  const [collapsed, setCollapsed] = useState(false);
  const prev = useRef(path);
  const show = (c: boolean) => {
    document.documentElement.dataset.sidebar = c ? "collapsed" : "open";
    setCollapsed(c);
  };
  useEffect(() => setCollapsed(document.documentElement.dataset.sidebar === "collapsed"), []);
  // Home is a full-width landing page: minimized there, opened again on the way into the app. Neither is saved.
  useEffect(() => {
    if (path === "/") show(true);
    else if (prev.current === "/") show(false);
    prev.current = path;
  }, [path]);
  const active = (href: string) => (href === "/" ? path === "/" : path === href || path.startsWith(`${href}/`));
  function toggle() {
    const next = !collapsed;
    try {
      localStorage.setItem("watch-dawgs-sidebar", next ? "collapsed" : "open");
    } catch {
      /* not persisted */
    }
    show(next);
  }
  return (
    <aside className="sidebar">
      <div className="brand-row">
        <Link href="/" className="brand" title="Watch_Dawgs home">
          <img src="/logo.png" alt="" />
          <span className="brand-text">
            Watch_Dawgs
            <small>Vulnerability triage</small>
          </span>
        </Link>
        <button type="button" className="icon-btn" onClick={toggle} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} title={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
          <Icon name="panel" />
        </button>
      </div>
      <nav aria-label="Main" className="nav">
        {NAV.map((g) => (
          <div key={g.group || "start"} className="nav-group">
            {g.group && <span className="nav-label">{g.group}</span>}
            {g.items.map((i) => (
              <Link key={i.href} href={i.href} className="nav-link" aria-current={active(i.href) ? "page" : undefined} title={collapsed ? i.label : undefined}>
                <Icon name={i.icon} />
                <span className="nav-text">{i.label}</span>
              </Link>
            ))}
          </div>
        ))}
      </nav>
      <ProfileMenu />
    </aside>
  );
}

/** Breadcrumb on the left, the selected profile's picture on the right. */
export function TopBar() {
  const path = usePathname();
  const { me } = useMe();
  const [first, second] = path.split("/").filter(Boolean);
  const group = NAV.find((g) => g.items.some((i) => i.href === `/${first}`));
  const item = group?.items.find((i) => i.href === `/${first}`);
  return (
    <header className="topbar">
      <nav className="crumbs" aria-label="Breadcrumb">
        {!first ? (
          <b>Home</b>
        ) : (
          <>
            <span>{group?.group}</span>
            <Icon name="slash" size={14} />
            {second && first === "findings" ? (
              <>
                <Link href="/findings">{item?.label}</Link>
                <Icon name="slash" size={14} />
                <b>Finding #{second}</b>
              </>
            ) : (
              <b>{item?.label ?? first}</b>
            )}
          </>
        )}
      </nav>
      {me && <Avatar user={me} />}
    </header>
  );
}

export function ThemeToggle() {
  const [theme, setTheme] = useState<string | null>(null);
  useEffect(() => setTheme(document.documentElement.dataset.theme ?? "dark"), []);
  const next = theme === "light" ? "dark" : "light";
  return (
    <button
      className="theme-toggle"
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      onClick={() => {
        document.documentElement.dataset.theme = next;
        try {
          localStorage.setItem("watch-dawgs-theme", next);
        } catch {
          /* not persisted */
        }
        setTheme(next);
      }}
    >
      <Icon name={theme === "light" ? "moon" : "sun"} />
    </button>
  );
}

/* ---------------- layout pieces ---------------- */

export function PageIntro(p: { title: string; lede: string; aim?: string; audience?: string; does?: string; flow?: FlowStep[]; children?: React.ReactNode }) {
  return (
    <header className="intro">
      <h1>{p.title}</h1>
      <p className="lede">{p.lede}</p>
      {p.aim && (
        <dl className="intro-meta">
          <div>
            <dt>Aim</dt>
            <dd>{p.aim}</dd>
          </div>
          <div>
            <dt>Who it is for</dt>
            <dd>{p.audience}</dd>
          </div>
          <div>
            <dt>What happens here</dt>
            <dd>{p.does}</dd>
          </div>
        </dl>
      )}
      {p.flow && <Flow steps={p.flow} label="Flow, current step highlighted" />}
      {p.children}
    </header>
  );
}

export function Section({ title, desc, actions, children, id }: { title: React.ReactNode; desc?: React.ReactNode; actions?: React.ReactNode; children: React.ReactNode; id?: string }) {
  return (
    <section className="section" id={id} aria-label={typeof title === "string" ? title : undefined}>
      <div className="section-head">
        <div>
          <h2>{title}</h2>
          {desc && <p className="desc">{desc}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

export type FlowStep = { label: string; sub?: string; on?: boolean };

const WORKFLOW: FlowStep[] = [
  { label: "Upload SBOM", sub: "inventory and context" },
  { label: "Match and score", sub: "OSV ranges, policy v1" },
  { label: "Findings", sub: "ranked P0–P3" },
  { label: "Upgrade plans", sub: "fewest upgrades first" },
  { label: "Tickets", sub: "approve and fix" },
  { label: "Re-scan", sub: "proves the fix" },
];

/** The one end-to-end workflow, shown on every step's page with that page's step lit. */
export const workflowAt = (label: string) => WORKFLOW.map((s) => ({ ...s, on: s.label === label }));

/** Connected left-to-right steps; the CSS turns it vertical when its container is narrow. */
export function Flow({ steps, label }: { steps: FlowStep[]; label?: string }) {
  return (
    <div className="flow-wrap">
      <ol className="flow" aria-label={label}>
        {steps.map((s) => (
          <li key={s.label} className={s.on ? "on" : undefined}>
            <i className="flow-dot" aria-hidden="true" />
            <b>{s.label}</b>
            {s.sub && <span>{s.sub}</span>}
          </li>
        ))}
      </ol>
    </div>
  );
}

export function Stat({ label, value, hint, dot }: { label: string; value: React.ReactNode; hint?: string; dot?: Band | "accent" }) {
  return (
    <div className="stat">
      <span className="stat-label">
        {dot && <i className={dot === "accent" ? undefined : `fill-${dot}`} style={dot === "accent" ? { background: "var(--accent)" } : undefined} />}
        {label}
      </span>
      <span className="stat-value">{value}</span>
      {hint && <span className="stat-hint">{hint}</span>}
    </div>
  );
}

export function Notice({ tone = "info", icon, children }: { tone?: "info" | "warn" | "ai"; icon?: string; children: React.ReactNode }) {
  return (
    <div className={`notice ${tone}`}>
      <Icon name={icon ?? (tone === "warn" ? "alert" : tone === "ai" ? "sparkle" : "info")} />
      <div>{children}</div>
    </div>
  );
}

/** The product never claims exploitability: a finding means the vulnerable version is present. */
export function PresenceNote() {
  return (
    <p className="note">
      <Icon name="shield" size={15} />
      <span>
        <b>Present, not proven exploitable.</b> A finding means the installed version is inside an advisory&apos;s affected range. Whether your code reaches the
        vulnerable function is not assessed.
      </span>
    </p>
  );
}

export function ReadMore({ children, label = "Show details" }: { children: React.ReactNode; label?: string }) {
  return (
    <details className="more">
      <summary>{label}</summary>
      <div>{children}</div>
    </details>
  );
}

/* ---------------- badges & charts ---------------- */

export function BandBadge({ band, long }: { band: string; long?: boolean }) {
  const info = BAND_INFO[band as Band];
  return (
    <span className="band" title={info ? `${band} · ${info.label} priority (risk ${info.range}, fix within ${info.sla} days)` : band}>
      <i className={`fill-${band}`} />
      {band}
      {long && info && <span className="band-label">{info.label}</span>}
    </span>
  );
}

export function RiskScore({ risk, band }: { risk: number; band: string }) {
  return (
    <span className="risk" title={`Risk ${risk.toFixed(1)} of 100 · band ${band}`}>
      {risk.toFixed(1)}
      <span className="risk-track">
        <span className={`risk-fill fill-${band}`} style={{ width: `${Math.min(100, risk)}%` }} />
      </span>
    </span>
  );
}

export const AiTag = ({ text = "AI-generated" }: { text?: string }) => (
  <span className="tag ai">
    <Icon name="sparkle" size={12} /> {text}
  </span>
);
export const VerifiedTag = ({ text = "Verified by Watch_Dawgs" }: { text?: string }) => (
  <span className="tag ok">
    <Icon name="check" size={12} /> {text}
  </span>
);

/** Band shares as one stacked bar (identity never by colour alone: pair with BandLegend). */
export function BandBar({ counts }: { counts: Partial<Record<Band, number>> }) {
  const total = BANDS.reduce((n, b) => n + (counts[b] ?? 0), 0);
  if (!total) return <div className="stacked" style={{ background: "var(--panel-3)", borderRadius: 3 }} />;
  return (
    <div className="stacked" role="img" aria-label={BANDS.map((b) => `${b} ${counts[b] ?? 0}`).join(", ")}>
      {BANDS.map((b) => (counts[b] ? <span key={b} className={`fill-${b}`} style={{ flex: counts[b] }} title={`${b} · ${BAND_INFO[b].label}: ${counts[b]}`} /> : null))}
    </div>
  );
}

export function BandLegend({ counts }: { counts?: Partial<Record<Band, number>> }) {
  const total = counts ? BANDS.reduce((n, b) => n + (counts[b] ?? 0), 0) : 0;
  return (
    <div className="legend">
      {BANDS.map((b) => (
        <span key={b}>
          <i className={`fill-${b}`} />
          {b} {BAND_INFO[b].label}
          {counts && (
            <>
              <b>{counts[b] ?? 0}</b>
              {total > 0 && <span className="muted">{Math.round((100 * (counts[b] ?? 0)) / total)}%</span>}
            </>
          )}
        </span>
      ))}
    </div>
  );
}

/** Single-series horizontal bars with direct value labels. */
export function Bars({ rows, max, neutral }: { rows: { label: React.ReactNode; value: number; display?: string; title?: string }[]; max?: number; neutral?: boolean }) {
  const top = max ?? Math.max(...rows.map((r) => r.value), 0);
  return (
    <div className="bars">
      {rows.map((r, i) => (
        <div className="bar-row" key={i} title={r.title}>
          <span>{r.label}</span>
          <span className="bar-track">
            <span className={`bar-fill${neutral ? " neutral" : ""}`} style={{ width: `${top ? (100 * r.value) / top : 0}%` }} />
          </span>
          <span className="bar-value">{r.display ?? r.value}</span>
        </div>
      ))}
    </div>
  );
}

/** Fades children in when they scroll into view. */
export function Reveal({ children, className = "", delay = 0 }: { children: React.ReactNode; className?: string; delay?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const [inView, setInView] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(([e]) => e.isIntersecting && (setInView(true), io.disconnect()), { threshold: 0.12 });
    io.observe(el);
    return () => io.disconnect();
  }, []);
  return (
    <div ref={ref} className={`reveal${inView ? " in" : ""} ${className}`} style={{ transitionDelay: `${delay}ms` }}>
      {children}
    </div>
  );
}

export function Loading({ lines = 3 }: { lines?: number }) {
  return (
    <div className="stack-sm" aria-busy="true" aria-label="Loading" style={{ padding: "8px 0" }}>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${90 - i * 14}%` }} />
      ))}
    </div>
  );
}

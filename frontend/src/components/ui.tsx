// MCPAudit component library. Every page composes these; pages do not invent
// their own colours, type sizes or spacing. Tokens live in index.css.
import {
  AlertTriangle,
  Check,
  CircleAlert,
  CircleCheck,
  Copy,
  Info,
  Loader2,
  type LucideIcon,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type Ref,
  type SelectHTMLAttributes,
} from "react";
import { Link } from "react-router-dom";

import { SEVERITIES, SEVERITY_LABEL } from "../lib/format";
import type { CheckStatus, Confidence, Kind, Severity } from "../lib/types";

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

export const ICON = { size: 16, strokeWidth: 1.75 } as const;

// ------------------------------------------------------------------ severity & status
const SEV_TEXT: Record<string, string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-sev-medium",
  low: "text-sev-low",
  info: "text-sev-info",
  none: "text-sev-none",
};
const SEV_BG: Record<string, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
  none: "bg-sev-none",
  "none-faint": "bg-line-strong",
};

/** The one way a severity is shown: square marker + label. Critical alone is a solid tag. */
export function SeverityTag({ severity, compact }: { severity: Severity | "none" | string; compact?: boolean }) {
  const label = SEVERITY_LABEL[severity] ?? severity;
  if (severity === "critical") {
    return (
      <span className="inline-flex h-5 items-center rounded-sm bg-sev-critical px-1.5 text-2xs font-semibold uppercase tracking-wide text-white">
        {compact ? "Crit" : label}
      </span>
    );
  }
  return (
    <span className={cx("inline-flex h-5 items-center gap-1.5 text-2xs font-semibold uppercase tracking-wide", SEV_TEXT[severity] ?? SEV_TEXT.info)}>
      <span aria-hidden className={cx("size-2 rounded-[1px]", SEV_BG[severity] ?? SEV_BG.info)} />
      {label}
    </span>
  );
}

export function SeverityDot({ severity }: { severity: string }) {
  return <span aria-hidden className={cx("inline-block size-2 shrink-0 rounded-[1px]", SEV_BG[severity] ?? SEV_BG.info)} />;
}

/** Proportional distribution of severities, with exact counts beside it. */
export function SeverityBar({ counts, label }: { counts: Record<Severity, number>; label: string }) {
  const total = SEVERITIES.reduce((s, k) => s + (counts[k] ?? 0), 0);
  return (
    <div>
      <div role="img" aria-label={`${label}: ${SEVERITIES.map((s) => `${counts[s] ?? 0} ${s}`).join(", ")}`} className="flex h-2 w-full overflow-hidden rounded-sm bg-surface-2">
        {total > 0 &&
          SEVERITIES.map((s) =>
            counts[s] ? <span key={s} className={SEV_BG[s]} style={{ width: `${(counts[s] / total) * 100}%` }} /> : null,
          )}
      </div>
      <dl className="mt-2.5 grid grid-cols-5 gap-2">
        {SEVERITIES.map((s) => (
          <div key={s} className="min-w-0">
            <dt className="flex items-center gap-1.5 text-2xs uppercase tracking-wide text-muted">
              <SeverityDot severity={s} />
              <span className="truncate">{SEVERITY_LABEL[s]}</span>
            </dt>
            <dd className={cx("mt-0.5 text-lg font-semibold tabular-nums", counts[s] ? "text-fg" : "text-faint")}>{counts[s] ?? 0}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/** Inline per-severity counts for table cells: "2 · 13 · 6 · 2". Zero counts are faint. */
export function SeverityCounts({ counts, include = ["critical", "high", "medium", "low"] }: { counts: Record<Severity, number>; include?: Severity[] }) {
  return (
    <span className="inline-flex items-center gap-2.5 text-xs tabular-nums">
      {include.map((s) => (
        <span key={s} title={`${counts[s] ?? 0} ${s}`} className={cx("inline-flex items-center gap-1", counts[s] ? "font-medium text-fg" : "text-muted")}>
          <SeverityDot severity={counts[s] ? s : "none-faint"} />
          <span className="sr-only">{s}</span>
          {counts[s] ?? 0}
        </span>
      ))}
    </span>
  );
}

export function KindTag({ kind }: { kind: Kind }) {
  const title =
    kind === "indicator" ? "Heuristic indicator: requires manual validation" : kind === "observation" ? "Observation: informational" : "Finding: condition confirmed in the input";
  return (
    <span
      title={title}
      className={cx(
        "inline-flex h-5 items-center rounded-sm border px-1.5 text-2xs font-medium",
        kind === "indicator" ? "border-dashed border-warn text-warn" : kind === "observation" ? "border-line text-muted" : "border-line-strong text-fg-2",
      )}
    >
      {kind}
    </span>
  );
}

export function ConfidenceTag({ confidence }: { confidence: Confidence }) {
  const bars = confidence === "high" ? 3 : confidence === "medium" ? 2 : 1;
  return (
    <span title={`${confidence} confidence`} className="inline-flex items-center gap-1.5 text-xs text-fg-2">
      <span aria-hidden className="inline-flex items-end gap-px">
        {[1, 2, 3].map((i) => (
          <span key={i} className={cx("w-[3px] rounded-[1px]", i <= bars ? "bg-fg-2" : "bg-line-strong")} style={{ height: 4 + i * 2 }} />
        ))}
      </span>
      {confidence}
    </span>
  );
}

export const CHECK_STATUS_LABEL: Record<CheckStatus, string> = {
  passed: "Passed",
  failed: "Produced results",
  skipped: "Skipped",
  error: "Not performed",
  not_applicable: "Not applicable",
};

export function CheckStatusTag({ status }: { status: CheckStatus }) {
  const cls = {
    passed: "text-ok",
    failed: "text-fg-2",
    skipped: "text-warn",
    error: "text-danger",
    not_applicable: "text-muted",
  }[status];
  return <span className={cx("text-xs font-medium", cls)}>{CHECK_STATUS_LABEL[status]}</span>;
}

// ------------------------------------------------------------------ layout primitives
export function PageHeader({
  crumbs,
  title,
  meta,
  actions,
}: {
  crumbs?: { label: string; to?: string }[];
  title: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="mb-6 border-b border-line pb-4">
      {crumbs && crumbs.length > 0 && (
        <nav aria-label="Breadcrumb" className="mb-1.5">
          <ol className="flex flex-wrap items-center gap-1 text-xs text-muted">
            {crumbs.map((c, i) => (
              <li key={`${c.label}-${i}`} className="flex min-w-0 items-center gap-1">
                {i > 0 && <span aria-hidden className="text-faint">/</span>}
                {c.to ? (
                  <Link to={c.to} className="truncate hover:text-fg hover:underline">
                    {c.label}
                  </Link>
                ) : (
                  <span className="truncate">{c.label}</span>
                )}
              </li>
            ))}
          </ol>
        </nav>
      )}
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-[-0.01em] text-fg [overflow-wrap:anywhere]">{title}</h1>
          {meta && <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted">{meta}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}

/** A titled region of a page. Structure comes from the heading rule, not a box. */
export function Section({
  title,
  description,
  actions,
  children,
  id,
  className,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  id?: string;
  className?: string;
}) {
  const autoId = useId();
  const headingId = id ?? `s${autoId.replace(/:/g, "")}`;
  return (
    <section aria-labelledby={headingId} className={cx("min-w-0", className)}>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
        <div className="min-w-0">
          <h2 id={headingId} className="text-sm font-semibold text-fg">
            {title}
          </h2>
          {description && <p className="mt-0.5 text-xs text-muted">{description}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </section>
  );
}

/** A bordered surface. Used for tables, evidence and forms, not for every block. */
export function Panel({ children, className, padded }: { children: ReactNode; className?: string; padded?: boolean }) {
  return <div className={cx("relative min-w-0 overflow-hidden rounded-md border border-line bg-surface", padded && "p-4", className)}>{children}</div>;
}

export function TableScroll({ children, label }: { children: ReactNode; label?: string }) {
  return (
    // `relative` keeps absolutely positioned descendants (sr-only labels) inside the scroll
    // box; otherwise they escape it and widen the page on narrow screens.
    <div className="relative overflow-x-auto" role={label ? "region" : undefined} aria-label={label} tabIndex={label ? 0 : undefined}>
      {children}
    </div>
  );
}

/** Label/value pairs in an aligned grid. */
export function KeyValue({ items, className, labelWidth = "9rem" }: { items: [ReactNode, ReactNode][]; className?: string; labelWidth?: string }) {
  return (
    <dl className={cx("grid gap-x-4 gap-y-1.5 text-sm", className)} style={{ gridTemplateColumns: `minmax(0, ${labelWidth}) minmax(0, 1fr)` }}>
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 text-fg [overflow-wrap:anywhere]">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cx("font-mono text-xs [overflow-wrap:anywhere]", className)}>
      {children}
    </span>
  );
}

// ------------------------------------------------------------------ copy & code
export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), 1600);
    return () => clearTimeout(t);
  }, [state]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setState("done");
    } catch {
      setState("failed");
    }
  };
  return (
    <button
      type="button"
      onClick={() => void copy()}
      aria-label={state === "done" ? `${label}: copied` : label}
      title={label}
      className="inline-flex h-6 items-center gap-1 rounded-sm px-1.5 text-2xs font-medium text-muted hover:bg-surface-2 hover:text-fg"
    >
      {state === "done" ? <Check size={13} strokeWidth={2} /> : <Copy size={13} strokeWidth={1.75} />}
      {state === "done" ? "Copied" : state === "failed" ? "Copy failed" : "Copy"}
    </button>
  );
}

/** Monospace block for evidence and commands. Text only: never HTML. */
export function CodeBlock({ children, label, copy = true, maxHeight = "20rem" }: { children: string; label?: ReactNode; copy?: boolean; maxHeight?: string }) {
  return (
    <div className="min-w-0 overflow-hidden rounded-md border border-line bg-surface-2">
      {(label || copy) && (
        <div className="flex items-center justify-between gap-2 border-b border-line px-3 py-1">
          <span className="text-2xs font-medium uppercase tracking-wide text-muted">{label}</span>
          {copy && <CopyButton value={children} />}
        </div>
      )}
      <pre className="overflow-auto whitespace-pre-wrap break-words px-3 py-2.5 font-mono text-xs leading-5 text-fg" style={{ maxHeight }}>
        {children}
      </pre>
    </div>
  );
}

/** A single technical value with a copy affordance (IDs, hashes, paths). */
export function CopyValue({ value, label }: { value: string; label: string }) {
  return (
    <span className="inline-flex min-w-0 max-w-full items-center gap-1">
      <Mono className="min-w-0 truncate" title={value}>
        {value}
      </Mono>
      <CopyButton value={value} label={`Copy ${label}`} />
    </span>
  );
}

// ------------------------------------------------------------------ feedback
type Tone = "info" | "warn" | "danger" | "ok";
const TONE: Record<Tone, { cls: string; icon: LucideIcon; iconCls: string }> = {
  info: { cls: "border-info-line bg-info-soft", icon: Info, iconCls: "text-accent" },
  warn: { cls: "border-warn-line bg-warn-soft", icon: AlertTriangle, iconCls: "text-warn" },
  danger: { cls: "border-danger-line bg-danger-soft", icon: CircleAlert, iconCls: "text-danger" },
  ok: { cls: "border-ok-line bg-ok-soft", icon: CircleCheck, iconCls: "text-ok" },
};

export function Notice({ tone = "info", title, children, action, role }: { tone?: Tone; title?: ReactNode; children?: ReactNode; action?: ReactNode; role?: "alert" | "status" }) {
  const t = TONE[tone];
  const Icon = t.icon;
  return (
    <div role={role} className={cx("flex gap-2.5 rounded-md border px-3 py-2.5 text-sm", t.cls)}>
      <Icon {...ICON} className={cx("mt-0.5 shrink-0", t.iconCls)} aria-hidden />
      <div className="min-w-0 flex-1 text-fg-2">
        {title && <p className="font-medium text-fg">{title}</p>}
        {children && <div className={title ? "mt-0.5" : ""}>{children}</div>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry, title = "Could not load this data" }: { error: Error; onRetry?: () => void; title?: string }) {
  return (
    <Notice
      tone="danger"
      role="alert"
      title={title}
      action={
        onRetry && (
          <Button size="sm" onClick={onRetry}>
            Retry
          </Button>
        )
      }
    >
      <span className="[overflow-wrap:anywhere]">Error: {error.message}</span>
    </Notice>
  );
}

export function EmptyState({ title, children, action, icon: Icon }: { title: string; children?: ReactNode; action?: ReactNode; icon?: LucideIcon }) {
  return (
    <div className="flex flex-col items-start gap-2 rounded-md border border-dashed border-line-strong px-5 py-6">
      {Icon && <Icon {...ICON} className="text-muted" aria-hidden />}
      <p className="text-sm font-medium text-fg">{title}</p>
      {children && <div className="max-w-prose text-sm text-muted">{children}</div>}
      {action && <div className="mt-1">{action}</div>}
    </div>
  );
}

/** Skeleton rows while data loads. Announced to screen readers once. */
export function Loading({ label = "Loading…", rows = 4 }: { label?: string; rows?: number }) {
  return (
    <div role="status" aria-live="polite" className="py-2">
      <span className="sr-only">{label}</span>
      <div aria-hidden className="space-y-2.5">
        {Array.from({ length: rows }, (_, i) => (
          <div key={i} className="h-3 animate-pulse rounded-sm bg-surface-2" style={{ width: `${90 - ((i * 17) % 40)}%` }} />
        ))}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ controls
type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
const BUTTON: Record<ButtonVariant, string> = {
  primary: "border border-accent bg-accent text-on-accent hover:bg-accent-hover hover:border-accent-hover",
  secondary: "border border-line-strong bg-surface text-fg hover:bg-surface-2",
  ghost: "border border-transparent text-fg-2 hover:bg-surface-2 hover:text-fg",
  danger: "border border-line-strong bg-surface text-danger hover:border-danger-line hover:bg-danger-soft",
};

export function buttonClass(variant: ButtonVariant = "secondary", size: "sm" | "md" = "md"): string {
  return cx(
    "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-45",
    size === "sm" ? "h-7 px-2.5 text-xs" : "h-8 px-3 text-sm",
    BUTTON[variant],
  );
}

export function Button({
  children,
  variant = "secondary",
  size = "md",
  icon: Icon,
  busy,
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: "sm" | "md";
  icon?: LucideIcon;
  busy?: boolean;
  ref?: Ref<HTMLButtonElement>;
}) {
  return (
    <button type="button" {...props} disabled={props.disabled || busy} aria-busy={busy || undefined} className={cx(buttonClass(variant, size), className)}>
      {busy ? <Loader2 size={14} strokeWidth={2} className="animate-spin" aria-hidden /> : Icon && <Icon size={14} strokeWidth={1.75} aria-hidden />}
      {children}
    </button>
  );
}

export function LinkButton({ to, children, variant = "secondary", size = "md", icon: Icon }: { to: string; children: ReactNode; variant?: ButtonVariant; size?: "sm" | "md"; icon?: LucideIcon }) {
  return (
    <Link to={to} className={buttonClass(variant, size)}>
      {Icon && <Icon size={14} strokeWidth={1.75} aria-hidden />}
      {children}
    </Link>
  );
}

export function TextLink({ to, children, className }: { to: string; children: ReactNode; className?: string }) {
  return (
    <Link to={to} className={cx("text-accent underline-offset-2 hover:underline", className)}>
      {children}
    </Link>
  );
}

export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="text-accent [overflow-wrap:anywhere] underline-offset-2 hover:underline">
      {children}
    </a>
  );
}

export const inputClass =
  "h-8 min-w-0 rounded-md border border-line-strong bg-surface px-2.5 text-sm text-fg placeholder:text-faint hover:border-faint disabled:cursor-not-allowed disabled:opacity-50";

/** Full width unless the caller sets a width (CSS order, not class order, decides conflicts). */
function withWidth(className: string | undefined): string {
  return cx(inputClass, !/(^|\s)(w-|flex-1)/.test(className ?? "") && "w-full", className);
}

export function Input(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={withWidth(props.className)} />;
}

export function Select({ children, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...props} className={cx(withWidth(props.className), "pr-7")}>
      {children}
    </select>
  );
}

/** Label above a control, with an optional hint below. */
export function Field({ label, hint, children, htmlFor }: { label: ReactNode; hint?: ReactNode; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="min-w-0">
      <label htmlFor={htmlFor} className="mb-1 block text-xs font-medium text-fg-2">
        {label}
      </label>
      {children}
      {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
    </div>
  );
}

export function Checkbox({ label, hint, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: ReactNode; hint?: ReactNode }) {
  return (
    <label className="flex items-start gap-2 text-sm text-fg">
      <input type="checkbox" {...props} className="mt-[3px] size-3.5 shrink-0" />
      <span className="min-w-0">
        {label}
        {hint && <span className="block text-xs text-muted">{hint}</span>}
      </span>
    </label>
  );
}

/** Segmented choice for a small set of mutually exclusive options. */
export function Segmented<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode }[]; label: string }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-md border border-line-strong bg-surface p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "h-6 rounded-[3px] px-2.5 text-xs font-medium whitespace-nowrap",
            value === o.value ? "bg-fg text-canvas" : "text-fg-2 hover:bg-surface-2",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Pagination({ offset, count, total, pageSize, onPage }: { offset: number; count: number; total: number; pageSize: number; onPage: (offset: number) => void }) {
  if (total <= pageSize && offset === 0) return <p className="px-3 py-2 text-xs text-muted">{total} total</p>;
  return (
    <div className="flex items-center justify-between gap-3 border-t border-line px-3 py-2 text-xs text-muted">
      <span className="tabular-nums">
        {total === 0 ? 0 : offset + 1}–{offset + count} of {total}
      </span>
      <span className="flex gap-1.5">
        <Button size="sm" disabled={offset === 0} onClick={() => onPage(Math.max(0, offset - pageSize))}>
          Previous
        </Button>
        <Button size="sm" disabled={offset + pageSize >= total} onClick={() => onPage(offset + pageSize)}>
          Next
        </Button>
      </span>
    </div>
  );
}

// ------------------------------------------------------------------ confirmation dialog
export interface ConfirmOptions {
  title: string;
  body: ReactNode;
  confirmLabel: string;
  tone?: "danger" | "primary";
}

/**
 * Accessible confirmation for destructive actions. Usage:
 *   const [dialog, confirm] = useConfirm();  …  if (await confirm({...})) doIt();  …  {dialog}
 */
export function useConfirm(): [ReactNode, (o: ConfirmOptions) => Promise<boolean>] {
  const [pending, setPending] = useState<{ o: ConfirmOptions; resolve: (v: boolean) => void }>();
  const confirm = useCallback((o: ConfirmOptions) => new Promise<boolean>((resolve) => setPending({ o, resolve })), []);
  const close = (v: boolean) => {
    pending?.resolve(v);
    setPending(undefined);
  };
  const dialog = pending ? <ConfirmDialog options={pending.o} onClose={close} /> : null;
  return [dialog, confirm];
}

function ConfirmDialog({ options, onClose }: { options: ConfirmOptions; onClose: (v: boolean) => void }) {
  const cancelRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    cancelRef.current?.focus();
    return () => previous?.focus?.();
  }, []);
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose(false);
    }
    if (e.key === "Tab" && boxRef.current) {
      const focusable = boxRef.current.querySelectorAll<HTMLElement>("button");
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last?.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first?.focus();
      }
    }
  };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-fg/30 p-4" onMouseDown={(e) => e.target === e.currentTarget && onClose(false)}>
      <div ref={boxRef} role="alertdialog" aria-modal="true" aria-labelledby={titleId} onKeyDown={onKeyDown} className="w-full max-w-md rounded-md border border-line bg-surface p-5 shadow-[0_8px_24px_rgba(16,24,40,0.12)]">
        <h2 id={titleId} className="text-base font-semibold text-fg">
          {options.title}
        </h2>
        <div className="mt-2 text-sm text-fg-2">{options.body}</div>
        <div className="mt-5 flex justify-end gap-2">
          <Button ref={cancelRef} onClick={() => onClose(false)}>
            Cancel
          </Button>
          <Button variant={options.tone === "primary" ? "primary" : "danger"} onClick={() => onClose(true)}>
            {options.confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}

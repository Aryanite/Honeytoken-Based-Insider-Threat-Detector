import clsx from 'clsx';

export function SeverityBadge({ severity }: { severity: string }) {
  const norm = severity.toLowerCase();
  const styles =
    norm === 'critical'
      ? 'bg-red-500/15 text-[var(--red)] border-red-500/25'
      : norm === 'high'
        ? 'bg-orange-500/15 text-[var(--orange)] border-orange-500/25'
        : norm === 'medium'
          ? 'bg-amber-500/15 text-[var(--amber)] border-amber-500/25'
          : norm === 'low'
            ? 'bg-sky-500/15 text-[var(--accent)] border-sky-500/25'
            : 'bg-neutral-500/15 text-[var(--text-secondary)] border-neutral-500/20';

  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize',
        styles,
      )}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const norm = status.toLowerCase();
  const styles =
    norm === 'active' || norm === 'resolved'
      ? 'bg-emerald-500/15 text-emerald-600 dark:text-[var(--green)] border-emerald-500/25'
      : norm === 'open'
        ? 'bg-red-500/15 text-[var(--red)] border-red-500/25'
        : norm === 'investigating' || norm === 'acknowledged'
          ? 'bg-sky-500/15 text-[var(--accent)] border-sky-500/25'
          : norm === 'expired' || norm === 'false_positive'
            ? 'bg-amber-500/15 text-[var(--amber)] border-amber-500/25'
            : 'bg-neutral-500/15 text-[var(--text-secondary)] border-neutral-500/20';

  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize',
        styles,
      )}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current opacity-85" />
      {status.replace('_', ' ')}
    </span>
  );
}

export function TokenTypeBadge({ type }: { type: string }) {
  const labelMap: Record<string, string> = {
    file_decoy: 'File Decoy',
    credential_file: 'Credential File',
    db_decoy: 'DB Decoy',
    web_decoy: 'Web Decoy',
  };
  return (
    <span className="inline-flex items-center rounded-md bg-[var(--bg-inset)] border border-[var(--border-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)]">
      {labelMap[type] || type}
    </span>
  );
}

export function SyntheticPill() {
  return (
    <span className="inline-flex items-center rounded-md border border-amber-500/30 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-amber-600 dark:text-[var(--amber)]">
      SYNTHETIC
    </span>
  );
}

export function SuppressedPill() {
  return (
    <span className="inline-flex items-center rounded-md border border-neutral-500/25 bg-neutral-500/10 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-[var(--text-secondary)]">
      SUPPRESSED
    </span>
  );
}

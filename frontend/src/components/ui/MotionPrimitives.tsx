import { ReactNode, useEffect } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { X } from 'lucide-react';
import clsx from 'clsx';

/**
 * Apple-style critically damped spring (bounce: 0, response ~0.32s)
 * Per apple-design skill: start most UI at damping 1.0 (bounce: 0), graceful & non-distracting.
 */
export const APPLE_SPRING = {
  type: 'spring' as const,
  bounce: 0,
  duration: 0.32,
};

export const APPLE_SHEET_SPRING = {
  type: 'spring' as const,
  bounce: 0,
  duration: 0.36,
};

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  layoutId,
  ariaLabel,
}: {
  options: SegmentedOption<T>[];
  value: T;
  onChange: (next: T) => void;
  layoutId: string;
  ariaLabel?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="apple-inset inline-flex flex-wrap items-center gap-0.5 p-1"
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(opt.value)}
            className={clsx(
              'apple-btn relative rounded-[9px] px-3 py-1.5 text-xs font-medium select-none',
              active
                ? 'text-[var(--text-primary)]'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]',
            )}
          >
            {active && (
              <motion.span
                layoutId={layoutId}
                transition={APPLE_SPRING}
                className="absolute inset-0 rounded-[9px] bg-[var(--bg-elevated)] shadow-sm border border-[var(--border-subtle)]"
                style={{ zIndex: 0 }}
              />
            )}
            <span className="relative z-10 inline-flex items-center gap-1.5">
              <span>{opt.label}</span>
              {opt.count !== undefined && (
                <span className="tabular-nums rounded-full bg-[var(--bg-hover)] px-1.5 py-0.2 text-[10px] font-semibold text-[var(--text-secondary)]">
                  {opt.count}
                </span>
              )}
            </span>
          </button>
        );
      })}
    </div>
  );
}

/**
 * Right-hand inspector sheet (interruptible, symmetric enter/exit from right).
 * Animates composite-only properties (`transform`, `opacity`).
 */
export function SlideOverSheet({
  open,
  onClose,
  title,
  subtitle,
  children,
  widthClass = 'max-w-xl',
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
  widthClass?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label={title}>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2, ease: [0.23, 1, 0.32, 1] }}
            onClick={onClose}
            className="fixed inset-0 bg-[var(--bg-scrim)] backdrop-blur-[2px]"
          />
          <motion.aside
            initial={{ x: '100%', opacity: 0.85 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: '100%', opacity: 0.85 }}
            transition={APPLE_SHEET_SPRING}
            className={clsx(
              'relative z-10 flex h-full w-full flex-col bg-[var(--bg-elevated)] border-l border-[var(--border-subtle)] shadow-[var(--shadow-floating)]',
              widthClass,
            )}
          >
            <header className="apple-glass sticky top-0 z-10 flex items-start justify-between gap-4 border-x-0 border-t-0 px-6 py-4">
              <div className="min-w-0">
                <h2 className="type-heading truncate text-lg font-semibold text-[var(--text-primary)]">
                  {title}
                </h2>
                {subtitle && (
                  <p className="mt-0.5 truncate font-mono text-xs text-[var(--text-secondary)]">
                    {subtitle}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close panel"
                className="apple-btn rounded-full p-2 text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
              >
                <X className="h-4 w-4" />
              </button>
            </header>
            <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
}

/**
 * Centered modal dialog.
 * Never animates from scale(0) — enters from scale(0.96) + opacity 0 per emil-design-eng.
 */
export function AppleModal({
  open,
  onClose,
  title,
  subtitle,
  children,
  maxWidthClass = 'max-w-lg',
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
  maxWidthClass?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label={title}
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.18, ease: [0.23, 1, 0.32, 1] }}
            onClick={onClose}
            className="fixed inset-0 bg-[var(--bg-scrim)] backdrop-blur-[3px]"
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 6 }}
            transition={APPLE_SPRING}
            className={clsx(
              'apple-card relative z-10 w-full overflow-hidden shadow-[var(--shadow-floating)]',
              maxWidthClass,
            )}
          >
            <div className="flex items-start justify-between gap-4 border-b border-[var(--border-subtle)] px-6 py-4">
              <div className="min-w-0">
                <h2 className="type-heading text-base font-semibold text-[var(--text-primary)]">
                  {title}
                </h2>
                {subtitle && (
                  <p className="mt-0.5 text-xs text-[var(--text-secondary)]">{subtitle}</p>
                )}
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close modal"
                className="apple-btn rounded-full p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="max-h-[78vh] overflow-y-auto px-6 py-5">{children}</div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}

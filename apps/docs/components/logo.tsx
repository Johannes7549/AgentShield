import type { SVGProps } from 'react';

/** The AgentShield mark: a shield split by a single checkpoint line. */
export function LogoMark(props: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" {...props}>
      <path
        d="M16 3.5 26.5 8v7.6c0 6.4-4.3 10.9-10.5 12.9C9.8 26.5 5.5 22 5.5 15.6V8L16 3.5Z"
        fill="currentColor"
        fillOpacity="0.12"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path d="M10.5 16.2h11" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="16" cy="16.2" r="2.4" fill="currentColor" />
    </svg>
  );
}

export function Logo({ className }: { className?: string }) {
  return (
    <span className={`inline-flex items-center gap-2 ${className ?? ''}`}>
      <LogoMark className="size-6 text-fd-primary" />
      <span className="text-[15px] font-semibold tracking-tight">AgentShield</span>
    </span>
  );
}

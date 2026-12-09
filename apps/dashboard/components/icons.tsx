// Small stroke icons drawn inline, so the console adds no icon dependency.
// Each takes the current text colour.

import type { SVGProps } from "react";

export type IconName =
  | "shield"
  | "overview"
  | "requests"
  | "rejected"
  | "approvals"
  | "alerts"
  | "agents"
  | "policies"
  | "chaos"
  | "lab"
  | "audit"
  | "members"
  | "account"
  | "check"
  | "cross"
  | "pause"
  | "dot"
  | "arrow-right"
  | "arrow-left"
  | "link"
  | "key"
  | "clock"
  | "copy"
  | "edit"
  | "ban"
  | "repeat"
  | "zap"
  | "bolt"
  | "lock"
  | "eye"
  | "eye-off"
  | "signout";

const paths: Record<IconName, string[]> = {
  shield: ["M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z", "M9 12l2 2 4-4"],
  overview: ["M4 13h6V4H4z", "M14 20h6v-9h-6z", "M14 8h6V4h-6z", "M4 20h6v-3H4z"],
  requests: ["M4 6h16", "M4 12h10", "M4 18h7", "M17 15l3 3-3 3"],
  rejected: ["M12 3a9 9 0 100 18 9 9 0 000-18z", "M5.6 5.6l12.8 12.8"],
  approvals: ["M9 11l3 3 8-8", "M20 12v7a1 1 0 01-1 1H5a1 1 0 01-1-1V5a1 1 0 011-1h11"],
  alerts: ["M12 4l9 16H3l9-16z", "M12 10v4", "M12 17.5v.01"],
  agents: ["M8 9h8v8H8z", "M12 5v4", "M5 13H3", "M21 13h-2", "M10 13h.01", "M14 13h.01", "M10 20v1", "M14 20v1"],
  policies: ["M7 3h7l5 5v13H7z", "M14 3v5h5", "M10 13h6", "M10 17h6"],
  chaos: ["M13 3L5 14h6l-1 7 8-11h-6l1-7z"],
  lab: ["M9 3h6", "M10 3v6l-5 9a2 2 0 002 3h10a2 2 0 002-3l-5-9V3", "M7.5 15h9"],
  audit: ["M9 7H7a4 4 0 000 8h2", "M15 7h2a4 4 0 010 8h-2", "M8 11h8"],
  members: ["M9 11a3 3 0 100-6 3 3 0 000 6z", "M3 20a6 6 0 0112 0", "M16 5a3 3 0 010 6", "M18 14a6 6 0 013 6"],
  account: ["M12 12a4 4 0 100-8 4 4 0 000 8z", "M4 21a8 8 0 0116 0"],
  check: ["M5 12l5 5 9-10"],
  cross: ["M6 6l12 12", "M18 6L6 18"],
  pause: ["M9 6v12", "M15 6v12"],
  dot: ["M12 11.5a.5.5 0 100 1 .5.5 0 000-1z"],
  "arrow-right": ["M5 12h14", "M13 6l6 6-6 6"],
  "arrow-left": ["M19 12H5", "M11 6l-6 6 6 6"],
  link: ["M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1", "M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"],
  key: ["M8 15a4 4 0 100-8 4 4 0 000 8z", "M11 11h10", "M18 11v3", "M15 11v2"],
  clock: ["M12 3a9 9 0 100 18 9 9 0 000-18z", "M12 7v5l3 2"],
  copy: ["M9 9h11v11H9z", "M5 15H4V4h11v1"],
  edit: ["M4 20h4L19 9l-4-4L4 16v4z", "M14 6l4 4"],
  ban: ["M12 3a9 9 0 100 18 9 9 0 000-18z", "M8 12h8"],
  repeat: ["M17 2l3 3-3 3", "M4 11V9a4 4 0 014-4h12", "M7 22l-3-3 3-3", "M20 13v2a4 4 0 01-4 4H4"],
  zap: ["M4 12h3l2-6 4 12 2-6h5"],
  bolt: ["M12 2v6", "M12 16v6", "M4.9 4.9l4.2 4.2", "M14.9 14.9l4.2 4.2", "M2 12h6", "M16 12h6"],
  lock: ["M6 11h12v10H6z", "M8 11V7a4 4 0 018 0v4"],
  eye: ["M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z", "M12 9a3 3 0 100 6 3 3 0 000-6z"],
  "eye-off": [
    "M10.6 5.1A10.4 10.4 0 0112 5c6.5 0 10 7 10 7a17.6 17.6 0 01-2.4 3.3",
    "M6.6 6.6C3.7 8.4 2 12 2 12s3.5 7 10 7c1.9 0 3.6-.6 5-1.5",
    "M9.9 9.9a3 3 0 004.2 4.2",
    "M3 3l18 18",
  ],
  signout: ["M15 4h3a1 1 0 011 1v14a1 1 0 01-1 1h-3", "M10 16l-4-4 4-4", "M6 12h10"],
};

export function Icon({ name, className, ...props }: { name: IconName } & SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden
      className={className ?? "h-4 w-4"}
      {...props}
    >
      {paths[name].map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}

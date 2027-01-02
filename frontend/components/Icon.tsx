const PATHS = {
  shield: "M12 2.8l8 3.1v5.6c0 5-3.3 8.5-8 10-4.7-1.5-8-5-8-10V5.9ZM8 12h8M12 8v8",
  overview: "M4 4h7v7H4ZM13 4h7v4h-7ZM13 11h7v9h-7ZM4 14h7v6H4Z",
  access:
    "M6 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5ZM18 3.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5ZM18 15.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5ZM8.4 11 15.7 7.2M8.4 13l7.3 3.8",
  findings: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13ZM15.3 15.3 20.5 20.5",
  fixes: "M4 7l2 2 3-4M4 16l2 2 3-4M12.5 7.5H20M12.5 16.5H20",
  devices: "M5 5h14v10H5ZM2.5 19h19",
  cloud: "M7 18.5a4.2 4.2 0 0 1-.4-8.4 5.8 5.8 0 0 1 11-.6 4.5 4.5 0 0 1-.4 9Z",
  activity: "M3 12h4l3-7 4 14 3-7h4",
  building: "M4 20V6l8-3v17M12 9l8 2v9M2.5 20h19M7.5 9.5v.1M7.5 13v.1M7.5 16.5v.1M16 14v.1M16 17v.1",
  updown: "M7 10l5-5 5 5M7 14l5 5 5-5",
  high: "M12 3.5 21.5 20h-19ZM12 10v4.5M12 17.2v.1",
  medium: "M12 2.8 21.2 12 12 21.2 2.8 12ZM12 8.3v4.4M12 15.6v.1",
  low: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16ZM8.5 12h7",
  blocked: "M12 3l7.5 3v5.5c0 4.6-3.1 7.9-7.5 9.5-4.4-1.6-7.5-4.9-7.5-9.5V6ZM9 12h6",
  done: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM8 12.3l2.7 2.7L16 9.6",
  waiting: "M7 3h10M7 21h10M8 3v4l4 5 4-5V3M8 21v-4l4-5 4 5v4",
} as const;

export type IconName = keyof typeof PATHS;

/** A small line icon. Always decoration: the text beside it says the same. */
export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg
      className="icon"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}

const SEVERITY_ICON: Record<string, IconName> = { high: "high", medium: "medium", low: "low" };

/** A severity as an icon and a word, in its colour. */
export function SeverityTag({ severity, label }: { severity: string; label: string }) {
  return (
    <span className={`tag tag-${severity in SEVERITY_ICON ? severity : "none"}`}>
      <Icon name={SEVERITY_ICON[severity] ?? "low"} size={16} />
      {label}
    </span>
  );
}

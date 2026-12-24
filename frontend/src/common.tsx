import type { ReactNode } from "react";
import {
  Globe,
  Network,
  Link2,
  Fingerprint,
  ChevronRight,
  Inbox,
} from "lucide-react";
import type { Row, State, Detail } from "./api";
export const colors: Record<string, string> = {
  Critical: "#ff647c",
  High: "#ff985d",
  Medium: "#eac063",
  Low: "#43cfb0",
  Unknown: "#8695aa",
};
export const palette = [
  "#38c8bb",
  "#649efa",
  "#ae8def",
  "#e5ad65",
  "#73cede",
  "#eb84b4",
  "#8396ae",
];
export const stamp = (s?: string | null) =>
  s
    ? new Date(s).toISOString().slice(0, 16).replace("T", " ") + " UTC"
    : "Unavailable";
export const short = (s: string, n = 40) =>
  s.length > n ? s.slice(0, n - 7) + "..." + s.slice(-4) : s;
export function Badge({ value }: { value: string }) {
  return (
    <span className="badge" style={{ color: colors[value] || "#79bbfa" }}>
      <i />
      {value}
    </span>
  );
}
export function Entity({ row }: { row: Row }) {
  const I =
    row.kind === "URL"
      ? Link2
      : row.kind === "domain"
        ? Globe
        : row.kind.startsWith("IP")
          ? Network
          : Fingerprint;
  return (
    <span className="entity" title={row.ioc}>
      <I size={15} />
      {short(row.ioc, 38)}
    </span>
  );
}
export function Empty({
  title,
  children,
}: {
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <Inbox size={22} />
      <b>{title}</b>
      {children}
    </div>
  );
}
export function Panel({
  title,
  action,
  children,
  cls = "",
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
  cls?: string;
}) {
  return (
    <section className={"card " + cls}>
      <div className="panelhead">
        <h2>{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}
export function Jump({ label, click }: { label: string; click: () => void }) {
  return (
    <button className="jump" onClick={click}>
      {label}
      <ChevronRight size={14} />
    </button>
  );
}
export const pages = [
  "Overview",
  "IOC Investigation",
  "Bulk Analysis",
  "IOC Relationships",
  "Threat Hunting",
  "Internal Exposure",
  "Investigation Cases",
  "Reports",
  "Settings",
];
export interface Props {
  state: State;
  record: Detail | null;
  go: (page: number, selectedCase?: string) => void;
  open: (id: string, page?: number) => Promise<void>;
  run: (f: () => Promise<void>) => Promise<void>;
  refresh: () => Promise<State>;
  busy: boolean;
}
export function Providers({ state }: { state: State }) {
  return (
    <div className="providers">
      {Object.entries(state.providers).map(([name, value]) => {
        const status =
          state.mode === "Simulated"
            ? name === "ThreatFox"
              ? "Disabled"
              : "Simulated"
            : value;
        return (
          <div key={name}>
            <span>{name}</span>
            <small>
              <i
                style={{
                  background:
                    status === "Configured"
                      ? "#43cfb0"
                      : status === "Simulated"
                        ? "#699ff4"
                        : "#74859a",
                }}
              />
              {status}
            </small>
          </div>
        );
      })}
    </div>
  );
}

import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import {
  Activity,
  ScanSearch,
  ShieldAlert,
  MonitorCheck,
  FolderOpen,
  Database,
  ArrowUpRight,
  Plus,
  ChartNoAxesCombined,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Badge,
  colors,
  Empty,
  Entity,
  Jump,
  palette,
  Panel,
  Providers,
  stamp,
  type Props,
} from "./common";
import type { Row } from "./api";

function counts(rows: Row[], key: "kind" | "severity") {
  const map = new Map<string, number>();
  rows.forEach((r) => map.set(r[key], (map.get(r[key]) || 0) + 1));
  return Array.from(map, ([name, value]) => ({ name, value })).sort(
    (a, b) => b.value - a.value,
  );
}
export function Overview({
  state,
  open,
  go,
  load,
  busy,
}: Props & { load: () => void }) {
  const { rows, cases, exposure, mode } = state;
  const unique = Array.from(
    new Map([...rows].reverse().map((r) => [r.ioc, r])).values(),
  );
  const risk = counts(unique, "severity").sort(
    (a, b) =>
      Object.keys(colors).indexOf(a.name) - Object.keys(colors).indexOf(b.name),
  );
  const types = counts(unique, "kind");
  const bins = new Map<string, number>();
  for (const r of rows) {
    const hour = stamp(r.timestamp).slice(0, 13);
    bins.set(hour, (bins.get(hour) || 0) + 1);
  }
  const activity = Array.from(bins, ([hour, count]) => ({ hour, count })).sort(
    (a, b) => a.hour.localeCompare(b.hour),
  );
  const metrics = [
    {
      label: "Investigations",
      value: rows.length,
      icon: Activity,
      color: "#47ccbf",
    },
    {
      label: "Unique indicators",
      value: unique.length,
      icon: ScanSearch,
      color: "#81adff",
    },
    {
      label: "High or critical",
      value: unique.filter((r) => (r.score ?? 0) >= 60).length,
      icon: ShieldAlert,
      color: "#ff876d",
    },
    {
      label: "Matched events",
      value: exposure?.matched ?? "—",
      icon: MonitorCheck,
      color: "#d5ad6b",
    },
    {
      label: "Active cases",
      value: cases.filter((c) => c.status !== "Closed").length,
      icon: FolderOpen,
      color: "#b490f4",
    },
  ];
  return (
    <>
      <div className="title">
        <div>
          <h1>Overview</h1>
          <p>Investigation activity and exposure in this session</p>
        </div>
        <div className="flex gap-2 flex-wrap">
          {mode === "Simulated" && !state.loaded && !exposure && (
            <Button variant="outline" disabled={busy} onClick={load}>
              <Database />
              Load demo scenario
            </Button>
          )}
          <Button
            onClick={() => {
              go(1);
              document
                .querySelector<HTMLInputElement>(".search input")
                ?.focus();
            }}
          >
            <Plus />
            New investigation
          </Button>
        </div>
      </div>
      {!rows.length ? (
        <section className="card welcome">
          <div className="welcomeIcon">
            <ChartNoAxesCombined size={32} />
          </div>
          <div>
            <h2>Start your first investigation</h2>
            <p>Search an IP address, URL, domain or file hash above.</p>
            {mode === "Simulated" && (
              <p>
                The demo scenario includes synthetic provider evidence, local
                events and three linked cases.
              </p>
            )}
          </div>
        </section>
      ) : (
        <>
          <div className="metrics">
            {metrics.map((m) => (
              <div key={m.label} className="card metric">
                <span>{m.label}</span>
                <strong>{m.value}</strong>
                <m.icon style={{ color: m.color }} />
              </div>
            ))}
          </div>
          <div className="charts">
            <Panel
              title="Investigation activity"
              action={<small>Active hours · UTC</small>}
            >
              {activity.length > 1 ? (
                <div className="chart">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={activity}
                      margin={{ top: 10, right: 14, bottom: 0, left: -23 }}
                    >
                      <CartesianGrid
                        vertical={false}
                        stroke="#263241"
                        strokeDasharray="3 4"
                      />
                      <XAxis
                        dataKey="hour"
                        tickFormatter={(v) =>
                          activity[0].hour.slice(0, 10) ===
                          activity.at(-1)?.hour.slice(0, 10)
                            ? v.slice(-2) + ":00"
                            : v.slice(5)
                        }
                        minTickGap={10}
                        tickLine={false}
                        axisLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        contentStyle={{
                          background: "#141f2b",
                          border: "1px solid #364659",
                        }}
                      />
                      <Area
                        type="monotone"
                        name="Investigations"
                        dataKey="count"
                        stroke="#3fd4c1"
                        strokeWidth={2}
                        dot={{ r: 3, fill: "#12282a" }}
                        fill="#32cbb7"
                        fillOpacity={0.1}
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <Empty title="One active hour">
                  Trends appear across multiple hours.
                </Empty>
              )}
            </Panel>
            <Panel title="Risk distribution">
              <div className="ringrow">
                <div className="donut">
                  <PieChart width={128} height={128}>
                    <Pie
                      data={risk}
                      dataKey="value"
                      cx="50%"
                      cy="50%"
                      innerRadius={46}
                      outerRadius={60}
                      paddingAngle={2}
                      stroke="none"
                      isAnimationActive={false}
                    >
                      {risk.map((d) => (
                        <Cell key={d.name} fill={colors[d.name]} />
                      ))}
                    </Pie>
                  </PieChart>
                  <div>
                    <strong>{unique.length}</strong>
                    <small>IOCs</small>
                  </div>
                </div>
                <div className="legend">
                  {risk.map((d) => (
                    <div key={d.name}>
                      <i style={{ background: colors[d.name] }} />
                      {d.name}
                      <b>{d.value}</b>
                    </div>
                  ))}
                </div>
              </div>
            </Panel>
            <Panel title="Indicator types">
              <div className="types">
                {types.map((d, i) => (
                  <div key={d.name}>
                    <span>{d.name}</span>
                    <div>
                      <div
                        style={{
                          width: (d.value / unique.length) * 100 + "%",
                          background: palette[i],
                        }}
                      />
                    </div>
                    <b>{d.value}</b>
                  </div>
                ))}
              </div>
            </Panel>
          </div>
        </>
      )}
      <div className="lower">
        <Panel
          title="Recent investigations"
          action={<Jump label="View all" click={() => go(7)} />}
        >
          {!rows.length ? (
            <Empty title="No investigations yet">
              Completed lookups will appear here.
            </Empty>
          ) : (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    {[
                      "Indicator",
                      "Type",
                      "Severity",
                      "Score",
                      "Time · UTC",
                      "",
                    ].map((s) => (
                      <th key={s}>{s}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.slice(0, 7).map((r) => (
                    <tr key={r.id} onClick={() => open(r.id, 1)}>
                      <td>
                        <button>
                          <Entity row={r} />
                        </button>
                      </td>
                      <td>{r.kind}</td>
                      <td>
                        <Badge value={r.severity} />
                      </td>
                      <td>{r.score ?? "—"}</td>
                      <td>{stamp(r.timestamp).slice(5, -4)}</td>
                      <td>
                        <ArrowUpRight size={15} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
        <div className="stack">
          <Panel
            title="Recent cases"
            action={<Jump label="Cases" click={() => go(6)} />}
          >
            {cases.length ? (
              cases.slice(0, 3).map((c) => (
                <button
                  className="caseitem"
                  key={c.id}
                  title={stamp(c.updated)}
                  onClick={() => go(6, c.id)}
                >
                  <i style={{ background: colors[c.severity] }} />
                  <span>{c.title}</span>
                  <small>{c.status}</small>
                </button>
              ))
            ) : (
              <Empty title="No cases yet" />
            )}
          </Panel>
          <Panel
            title="Provider access"
            action={<Jump label="Settings" click={() => go(8)} />}
          >
            <Providers state={state} />
          </Panel>
        </div>
      </div>
    </>
  );
}

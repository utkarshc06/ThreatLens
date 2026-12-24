import { useState } from "react";
import {
  ArrowUpDown,
  UploadCloud,
  Download,
  ChevronRight,
  ChevronLeft,
} from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  ResponsiveContainer,
  Tooltip,
} from "recharts";
import { Button } from "@/components/ui/button";
import {
  Panel,
  Badge,
  Entity,
  Empty,
  stamp,
  colors,
  type Props,
} from "./common";
import { call, save, type Row } from "./api";

export function downloads(
  p: Props,
  target: string,
  format: string,
  extra: object = {},
) {
  return p.run(async () => {
    const blob = await call<Blob>(
      "export",
      p.state.mode,
      { target, format, ...extra },
      true,
    );
    save(
      blob,
      "threatlens-" + p.state.mode.toLowerCase() + "-" + target + "." + format,
    );
  });
}
function Drop({
  logs,
  load,
  disabled,
}: {
  logs?: boolean;
  load: (f: File) => void;
  disabled: boolean;
}) {
  const [over, drag] = useState(false);
  return (
    <label
      className={"drop " + (over ? "over" : "")}
      onDragOver={(e) => {
        e.preventDefault();
        drag(true);
      }}
      onDragLeave={() => drag(false)}
      onDrop={(e) => {
        e.preventDefault();
        drag(false);
        if (!disabled && e.dataTransfer.files[0]) load(e.dataTransfer.files[0]);
      }}
    >
      <UploadCloud />
      <div>
        <b>
          Drop {logs ? "security events" : "an indicator CSV"} here or{" "}
          <span>browse files</span>
        </b>
        <p>
          {logs
            ? "CSV or JSON array · 1 MiB · 5,000 events · Local processing only"
            : "One column named ioc · 64 KiB · Up to 50 demo or 5 live rows"}
        </p>
      </div>
      <input
        type="file"
        aria-label={logs ? "Security events" : "Indicator CSV"}
        disabled={disabled}
        accept={logs ? ".csv,.json" : ".csv"}
        onChange={(e) => {
          if (e.target.files?.length) load(e.target.files[0]);
          e.target.value = "";
        }}
      />
    </label>
  );
}
function Pager({
  total,
  page,
  set,
}: {
  total: number;
  page: number;
  set: (v: number) => void;
}) {
  return (
    <div className="foot">
      <span>
        {total ? 10 * page + 1 : 0}–{Math.min(10 * page + 10, total)} of {total}
      </span>
      <div className="tools">
        <Button
          variant="outline"
          title="Previous page"
          disabled={!page}
          onClick={() => set(page - 1)}
        >
          <ChevronLeft />
        </Button>
        <Button
          variant="outline"
          title="Next page"
          disabled={(page + 1) * 10 >= total}
          onClick={() => set(page + 1)}
        >
          <ChevronRight />
        </Button>
      </div>
    </div>
  );
}
export function Bulk({ p }: { p: Props }) {
  const { state: s, run } = p;
  const [values, stage] = useState<string[]>([]),
    [progress, done] = useState(0),
    [filter, search] = useState(""),
    [risk, level] = useState("");
  const [page, set] = useState(0),
    [selected, choose] = useState<string[]>([]),
    [order, sort] = useState<keyof Row>("timestamp"),
    [asc, direction] = useState(false);
  const [batch, limit] = useState<string[]>([]);
  function file(f: File) {
    stage([]);
    done(0);
    void run(async () => {
      if (f.size > 65536) throw Error("Maximum 64 KiB.");
      stage(await call<string[]>("batch", s.mode, f));
    });
  }
  function analyze() {
    if (
      s.mode === "Live" &&
      !confirm(
        "Send these " +
          values.length +
          " indicators to authorized providers? Ensure none are confidential.",
      )
    )
      return;
    void run(async () => {
      const ids: string[] = [];
      choose([]);
      set(0);
      search("");
      level("");
      done(0);
      try {
        for (const value of values) {
          if (ids.length && s.mode === "Live")
            await new Promise((resolve) =>
              setTimeout(
                resolve,
                s.providers.VirusTotal === "Configured" ? 15000 : 1000,
              ),
            );
          ids.push(
            (
              await call<{ id: string }>("investigate", s.mode, {
                value,
                confirm: true,
              })
            ).id,
          );
          done(ids.length);
        }
      } finally {
        await p.refresh();
        limit(ids);
      }
    });
  }
  const filtered = s.rows.filter(
    (r) =>
      (!batch.length || batch.includes(r.id)) &&
      r.ioc.toLowerCase().includes(filter.toLowerCase()) &&
      (!risk || r.severity === risk),
  );
  filtered.sort(
    (a, b) =>
      (asc ? 1 : -1) *
      (order === "score"
        ? (a.score ?? -1) - (b.score ?? -1)
        : String(a[order]).localeCompare(String(b[order]))),
  );
  const visible = filtered.slice(page * 10, page * 10 + 10);
  const ids = selected.length ? selected : filtered.map((r) => r.id);
  return (
    <>
      <div className="title">
        <div>
          <h1>Bulk Analysis</h1>
          <p>Validate a batch or compare existing investigations.</p>
        </div>
        {batch.length > 0 && (
          <Button
            variant="outline"
            onClick={() => {
              limit([]);
              choose([]);
              set(0);
            }}
          >
            Show all records
          </Button>
        )}
      </div>
      <Drop disabled={p.busy} load={file} />
      {!!values.length && (
        <div className="card foot">
          <b>
            {progress} / {values.length} indicators processed
          </b>
          <progress value={progress} max={values.length} />
          <Button disabled={p.busy} onClick={analyze}>
            Analyze batch
          </Button>
        </div>
      )}
      <Panel
        title={batch.length ? "Batch results" : "Investigation records"}
        action={
          <div className="tools">
            {["csv", "json"].map((fmt) => (
              <Button
                key={fmt}
                variant="outline"
                disabled={p.busy || !ids.length}
                onClick={() => downloads(p, "records", fmt, { ids })}
              >
                <Download />
                {fmt.toUpperCase()} ({ids.length})
              </Button>
            ))}
          </div>
        }
      >
        <div className="body tools">
          <input
            placeholder="Filter indicators"
            value={filter}
            onChange={(e) => {
              search(e.target.value);
              set(0);
            }}
          />
          <select
            aria-label="Severity filter"
            value={risk}
            onChange={(e) => {
              level(e.target.value);
              set(0);
            }}
          >
            <option value="">All severities</option>
            {Object.keys(colors).map((k) => (
              <option key={k}>{k}</option>
            ))}
          </select>
          <small>
            {selected.length
              ? "Exporting selected rows across pages"
              : "Exporting filtered rows"}
          </small>
          {!!selected.length && (
            <button className="jump" onClick={() => choose([])}>
              Clear selection
            </button>
          )}
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>
                  <input
                    type="checkbox"
                    aria-label="Select page"
                    checked={
                      !!visible.length &&
                      visible.every((r) => selected.includes(r.id))
                    }
                    onChange={(e) =>
                      choose(
                        e.target.checked
                          ? [
                              ...new Set([
                                ...selected,
                                ...visible.map((r) => r.id),
                              ]),
                            ]
                          : selected.filter(
                              (id) => !visible.some((r) => r.id === id),
                            ),
                      )
                    }
                  />
                </th>
                {(
                  [
                    "ioc",
                    "kind",
                    "severity",
                    "score",
                    "confidence",
                    "timestamp",
                  ] as const
                ).map((k) => (
                  <th key={k}>
                    <button
                      className="tools"
                      onClick={() => {
                        sort(k);
                        direction(order !== k || !asc);
                        set(0);
                      }}
                    >
                      {k === "ioc"
                        ? "Indicator"
                        : k[0].toUpperCase() + k.slice(1)}{" "}
                      <ArrowUpDown size={12} />
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {visible.map((r) => (
                <tr key={r.id}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={"Select " + r.ioc}
                      checked={selected.includes(r.id)}
                      onChange={(e) =>
                        choose(
                          e.target.checked
                            ? [...selected, r.id]
                            : selected.filter((id) => id !== r.id),
                        )
                      }
                    />
                  </td>
                  <td>
                    <button onClick={() => p.open(r.id, 1)}>
                      <Entity row={r} />
                    </button>
                  </td>
                  <td>{r.kind}</td>
                  <td>
                    <Badge value={r.severity} />
                  </td>
                  <td>{r.score ?? "—"}</td>
                  <td>{r.confidence}</td>
                  <td>{stamp(r.timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!filtered.length && <Empty title="No matching records" />}
        <Pager total={filtered.length} page={page} set={set} />
      </Panel>
    </>
  );
}

const fields = [
  "source_ip",
  "destination_ip",
  "domain",
  "url",
  "file_hash",
  "hostname",
  "timestamp",
];
export function ExposurePage({ p }: { p: Props }) {
  const {
    state: { mode, exposure: e },
  } = p;
  const [cols, list] = useState<string[]>([]),
    [map, assign] = useState<Record<string, string>>({}),
    [page, set] = useState(0);
  const [filter, search] = useState(""),
    [host, focus] = useState("");
  const hits =
    e?.matches.filter(
      (m) =>
        (!host || m.host === host) &&
        Object.values(m).join(" ").toLowerCase().includes(filter.toLowerCase()),
    ) || [];
  const bins = new Map<string, Set<number>>();
  for (const m of hits)
    if (m.time) {
      const t = stamp(m.time).slice(0, 16);
      if (!bins.has(t)) bins.set(t, new Set());
      bins.get(t)!.add(m.event);
    }
  function file(f: File) {
    void p.run(async () => {
      if (f.size > 1048576) throw Error("Log upload exceeds 1 MiB.");
      const { columns } = await call<{ columns: string[] }>("events", mode, f);
      list(columns);
      assign(
        Object.fromEntries(
          fields.filter((k) => columns.includes(k)).map((k) => [k, k]),
        ),
      );
      set(0);
      search("");
      focus("");
      await p.refresh();
    });
  }
  return (
    <>
      <div className="title">
        <div>
          <h1>Internal Exposure Analysis</h1>
          <p>
            Exact matches against reviewed indicators · Logs stay on this
            computer
          </p>
        </div>
        {(cols.length > 0 || e) && (
          <Button
            variant="outline"
            onClick={() =>
              p.run(async () => {
                await call("clear", mode, {});
                list([]);
                await p.refresh();
              })
            }
          >
            Clear local events
          </Button>
        )}
      </div>
      <Drop logs load={file} disabled={p.busy} />
      {!!cols.length && (
        <Panel
          title="Field mapping"
          action={
            <Button
              disabled={p.busy || !p.state.rows.length}
              onClick={() =>
                p.run(async () => {
                  await call("match", mode, {
                    mapping: Object.fromEntries(
                      Object.entries(map).filter(([, v]) => v),
                    ),
                  });
                  set(0);
                  await p.refresh();
                })
              }
            >
              Match locally
            </Button>
          }
        >
          <div className="body tools">
            {fields.map((k) => (
              <label key={k}>
                {k}
                <select
                  value={map[k] || ""}
                  onChange={(ev) => assign({ ...map, [k]: ev.target.value })}
                >
                  <option value="">Skip</option>
                  {cols.map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </select>
              </label>
            ))}
          </div>
        </Panel>
      )}
      {!p.state.rows.length && (
        <p>Investigate indicators first to populate the matching set.</p>
      )}
      {e ? (
        <>
          <div className="metrics">
            {[
              ["Events analyzed", e.total],
              ["Matching events", e.matched],
              ["Matched IOCs", e.unique],
              ["Affected assets", e.hosts.length],
              ["Evidence hits", e.matches.length],
            ].map(([k, v]) => (
              <div key={k} className="metric card">
                <span>{k}</span>
                <strong>{v}</strong>
              </div>
            ))}
          </div>
          <Panel
            title="Event timeline"
            action={
              <small>
                {stamp(e.first)} → {stamp(e.last)}
              </small>
            }
          >
            {bins.size > 1 ? (
              <div className="chart">
                <ResponsiveContainer>
                  <BarChart
                    data={Array.from(bins, ([time, set]) => ({
                      time,
                      events: set.size,
                    }))}
                  >
                    <XAxis dataKey="time" tickFormatter={(t) => t.slice(5)} />
                    <YAxis allowDecimals={false} />
                    <Tooltip contentStyle={{ background: "#121d2a" }} />
                    <Bar
                      dataKey="events"
                      fill="#40c7b3"
                      maxBarSize={44}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="body">
                <p>
                  At least two distinct matching minutes are required for a
                  trend.
                </p>
              </div>
            )}
          </Panel>
          <Panel
            title="Matching evidence"
            action={
              <div className="tools">
                <Button
                  variant="outline"
                  onClick={() => downloads(p, "findings", "json")}
                >
                  All findings JSON
                </Button>
                <Button
                  variant="outline"
                  disabled={!e.matches.length}
                  onClick={() => downloads(p, "hits", "csv")}
                >
                  All hits CSV
                </Button>
              </div>
            }
          >
            <div className="tools body">
              <input
                placeholder="Search evidence"
                value={filter}
                onChange={(ev) => {
                  search(ev.target.value);
                  set(0);
                }}
              />
              <select
                aria-label="Host filter"
                value={host}
                onChange={(ev) => {
                  focus(ev.target.value);
                  set(0);
                }}
              >
                <option value="">All hosts</option>
                {e.hosts.map((h) => (
                  <option key={h}>{h}</option>
                ))}
              </select>
            </div>
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    {[
                      "Event",
                      "Time",
                      "Host",
                      "Source field",
                      "Matched value",
                      "Normalized IOC",
                    ].map((x) => (
                      <th key={x}>{x}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {hits.slice(page * 10, page * 10 + 10).map((m) => (
                    <tr key={m.event + m.field}>
                      <td>{m.event}</td>
                      <td>{stamp(m.time)}</td>
                      <td>{m.host || "—"}</td>
                      <td>
                        {m.column} · {m.field}
                      </td>
                      <td>{m.observed}</td>
                      <td>{m.ioc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!hits.length && (
              <Empty title="No exact matches">
                Check your mapping and telemetry coverage.
              </Empty>
            )}
            <Pager page={page} set={set} total={hits.length} />
          </Panel>
        </>
      ) : (
        <Empty title="No local results">
          Map fields and run a local match.
        </Empty>
      )}
    </>
  );
}

import { lazy, Suspense, useState } from "react";
import {
  FolderPlus,
  FileText,
  Search,
  Copy,
  Download,
  ShieldCheck,
} from "lucide-react";
import { Badge, Panel, stamp, Empty, colors, type Props } from "./common";
import { Button } from "@/components/ui/button";
import { save, type Detail } from "./api";
const Graph = lazy(() => import("./Graph"));
function prettify(key: string) {
  return (
    (
      { asn: "ASN", isp: "ISP", dns: "DNS", ioc: "IOC" } as Record<
        string,
        string
      >
    )[key] || key.replaceAll("_", " ")
  );
}
function Fields({ fields }: { fields: Record<string, unknown> }) {
  return (
    <dl>
      {Object.entries(fields).map(([key, v]) => (
        <div key={key}>
          <dt>{prettify(key)}</dt>
          <dd>
            {typeof v === "object" && v !== null ? (
              <details>
                <summary>
                  Inspect {Array.isArray(v) ? v.length + " entries" : "details"}
                </summary>
                <pre>{JSON.stringify(v, null, 2)}</pre>
              </details>
            ) : (
              String(v ?? "Unavailable")
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}
function Advice({ r }: { r: Detail }) {
  return (
    <div className="two">
      {Object.entries(r.guidance)
        .filter(([k]) => !["summary", "reasons"].includes(k))
        .map(([k, v]) => (
          <Panel title={prettify(k)} key={k}>
            <div className="body">
              {[v].flat().map((line, i) => (
                <p key={i}>{line}</p>
              ))}
            </div>
          </Panel>
        ))}
    </div>
  );
}
function Hunting({ r }: { r: Detail }) {
  const [tool, change] = useState("Splunk SPL"),
    [copied, copy] = useState("");
  const code = r.templates[tool] || r.templates["Splunk SPL"];
  return (
    <>
      <div className="callout">
        Unvalidated templates · Verify the schema, time window and permissions
        in your SIEM. Encoding is reversible.
      </div>
      <div className="lower">
        <Panel
          title="Query workspace"
          action={
            <div className="tools">
              <Button
                variant="outline"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(code);
                    copy("Copied");
                  } catch {
                    copy("Select text manually");
                  }
                }}
              >
                <Copy />
                {copied || "Copy"}
              </Button>
              <Button
                onClick={() =>
                  save(
                    new Blob([code]),
                    "threatlens." +
                      ({ Sigma: "yml", "Sentinel KQL": "kql" }[tool] || "spl"),
                  )
                }
              >
                <Download />
                Download
              </Button>
            </div>
          }
        >
          <div className="tabs">
            {Object.keys(r.templates).map((t) => (
              <button
                key={t}
                aria-pressed={t === tool}
                onClick={() => {
                  change(t);
                  copy("");
                }}
              >
                {t}
              </button>
            ))}
          </div>
          <pre className="query">
            {code
              .split(
                /("[^"]*"|\b(?:index|eval|where|or|let|OR|urldecode|base64_decode_tostring)\b|\|)/g,
              )
              .map((part, i) => (
                <span
                  key={i}
                  style={{
                    color:
                      i % 2
                        ? part.startsWith('"')
                          ? "#97dfae"
                          : "#c0a5ff"
                        : "#b9d7ff",
                  }}
                >
                  {part}
                </span>
              ))}
          </pre>
        </Panel>
        <Panel title="Field mapping">
          <div className="body stack">
            <p>
              {tool === "Sigma"
                ? "Map the selection fields to the named log source. Rule format is YAML 1.2 compatible JSON."
                : tool === "Splunk SPL"
                  ? "Replace index=security with your authorized index. urldecode reconstructs a literal for equality matching."
                  : "Replace SecurityEvents_CL with your workspace table. Base64 decoding reconstructs an exact literal."}
            </p>
            <code>
              {r.kind.startsWith("IP")
                ? "source_ip or destination_ip"
                : r.kind === "domain"
                  ? "domain"
                  : r.kind === "URL"
                    ? "url"
                    : "file_hash"}
            </code>
            <p>
              Normalize values at ingestion. An exact match warrants review, not
              automatic containment.
            </p>
            {!r.templates.Sigma && (
              <small>
                Sigma unavailable for this schema or wildcard value.
              </small>
            )}
          </div>
        </Panel>
      </div>
      <Advice r={r} />
    </>
  );
}
export function Investigation({
  p,
  page,
  attach,
  report,
}: {
  p: Props;
  page: number;
  attach: () => void;
  report: () => void;
}) {
  const { record: r, state, open } = p;
  const [tab, change] = useState("Overview");
  const search = () =>
    document.querySelector<HTMLInputElement>(".search input")?.focus();
  const title =
    page === 3
      ? "IOC Relationships"
      : page === 4
        ? "Threat Hunting"
        : "IOC Investigation";
  const select = (
    <select
      className="recordselect"
      aria-label="Investigation record"
      value={r?.id || ""}
      onChange={(e) => open(e.target.value)}
    >
      <option disabled value="">
        Select an investigation
      </option>
      {state.rows.map((row) => (
        <option key={row.id} value={row.id}>
          {row.ioc} · {stamp(row.timestamp)}
        </option>
      ))}
    </select>
  );
  return (
    <>
      <div className="title">
        <h1>{title}</h1>
        <div className="tools">
          {state.rows.length > 0 && select}
          <Button variant="outline" onClick={search}>
            <Search />
            New search
          </Button>
        </div>
      </div>
      {!r ? (
        <Empty title="Select a record or search above">
          Enter an IPv4, IPv6, URL, domain or file hash. Press Enter to
          investigate.
        </Empty>
      ) : (
        <>
          <div className="card record">
            <div>
              <small>
                {r.kind} · {state.mode} · {stamp(r.timestamp)}
              </small>
              <code>{r.ioc}</code>
            </div>
            <Badge value={r.severity} />
            <div className="tools">
              <Button variant="outline" onClick={attach}>
                <FolderPlus />
                Add to case
              </Button>
              <Button onClick={report}>
                <FileText />
                Generate report
              </Button>
            </div>
          </div>
          {page === 3 ? (
            <Suspense fallback="Building graph…">
              <Graph r={r} />
            </Suspense>
          ) : page === 4 ? (
            <Hunting r={r} />
          ) : (
            <>
              <div className="tabs">
                {[
                  "Overview",
                  "Evidence",
                  "Relationships",
                  "Timeline",
                  "Recommendations",
                ].map((t) => (
                  <button
                    key={t}
                    aria-pressed={t === tab}
                    onClick={() => change(t)}
                  >
                    {t}
                  </button>
                ))}
              </div>
              {tab === "Overview" && (
                <>
                  <div className="two">
                    <Panel
                      title="Executive assessment"
                      action={<ShieldCheck color="#4bdaca" size={18} />}
                    >
                      <div className="body stack">
                        <div className="assessment">
                          <strong style={{ color: colors[r.severity] }}>
                            {r.score ?? "—"}
                            <small> / 100</small>
                          </strong>
                          <div>
                            Confidence<b>{r.confidence}</b>
                          </div>
                          <div>
                            Coverage<b>{r.coverage}</b>
                          </div>
                          <div>
                            Events<b>{r.exposure?.matched ?? "—"}</b>
                          </div>
                        </div>
                        <p>{r.guidance.summary}</p>
                        <p>{r.guidance.potential_impact}</p>
                        {r.conflict && (
                          <b className="warn">
                            Conflicting verdicts. Verify timestamps.
                          </b>
                        )}
                      </div>
                    </Panel>
                    <Panel
                      title="Risk contributions"
                      action={<small>Heuristic · not probability</small>}
                    >
                      <div className="body stack">
                        {Object.entries(r.signals).map(([k, v]) => (
                          <div className="contrib" key={k}>
                            {k}
                            <meter min="0" max="100" value={v} />
                            <b>{v}</b>
                          </div>
                        ))}
                        <p>
                          {r.score === null
                            ? "No scorable evidence. Missing intelligence cannot establish safety."
                            : "Strongest signal + " +
                              r.bonus +
                              " corroboration points, capped at 100."}
                        </p>
                      </div>
                    </Panel>
                  </div>
                  <div className="two">
                    <Panel title="Scoring decisions">
                      <div className="body stack">
                        {r.reasons.map((s) => (
                          <p key={s}>{s}</p>
                        ))}
                      </div>
                    </Panel>
                    <Panel title={r.kind + " · Local observations"}>
                      <Fields fields={r.local} />
                    </Panel>
                  </div>
                </>
              )}
              {tab === "Evidence" && (
                <>
                  <p>
                    Only returned fields are included. Access denial does not
                    establish a premium requirement. Simulation uses fictional
                    fixture data.
                  </p>
                  <div className="two">
                    {Object.entries(r.providers).map(([name, entry]) => {
                      const { status, vendors, ...fields } = entry;
                      return (
                        <Panel
                          title={name}
                          key={name}
                          action={<Badge value={status} />}
                        >
                          <Fields fields={fields} />
                          {Array.isArray(vendors) && (
                            <div className="scroll engines">
                              <table>
                                <thead>
                                  <tr>
                                    <th>Detection engine</th>
                                    <th>Verdict</th>
                                    <th>Result</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {vendors.map((v, i) => (
                                    <tr key={i}>
                                      <td>{v.vendor}</td>
                                      <td>{v.category}</td>
                                      <td>{v.result ?? "—"}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </Panel>
                      );
                    })}
                  </div>
                </>
              )}
              {tab === "Relationships" && (
                <Suspense fallback="Building graph…">
                  <Graph r={r} />
                </Suspense>
              )}
              {tab === "Timeline" && (
                <Panel title="Dated provider observations">
                  {r.timeline.length ? (
                    r.timeline.map((t, i) => (
                      <div className="event" key={i}>
                        <small>{stamp(t.time)}</small>
                        <b>{t.source}</b>
                        {t.observation}
                      </div>
                    ))
                  ) : (
                    <Empty title="No dated provider observations">
                      Local lookup time is excluded.
                    </Empty>
                  )}
                </Panel>
              )}
              {tab === "Recommendations" && <Advice r={r} />}
            </>
          )}
        </>
      )}
    </>
  );
}

import { useEffect, useState, lazy, Suspense } from "react";
import { FileDown } from "lucide-react";
import { Badge, Empty, Panel, stamp, type Props } from "./common";
import { Button } from "@/components/ui/button";
import { call, save } from "./api";
import { downloads } from "./Tables";
const Preview = lazy(() => import("./Preview"));
export function Reports({ p, initial }: { p: Props; initial: string }) {
  const { state: s } = p;
  const [id, pick] = useState(initial || s.rows[0]?.id || s.cases[0]?.id);
  const [blob, preview] = useState<Blob>(),
    [error, fail] = useState("");
  const c = s.cases.find((x) => x.id === id),
    r = s.rows.find((x) => x.id === id);
  const target = c ? "case" : "records";
  const args = c ? { case_id: id } : { ids: [id], full: true };
  useEffect(() => {
    let active = true;
    preview(undefined);
    fail("");
    if (id)
      call<Blob>("export", s.mode, { target, ...args, format: "pdf" }, true)
        .then((b) => {
          if (active) preview(b);
        })
        .catch((e) => {
          if (active) fail(e.message);
        });
    return () => {
      active = false;
    };
  }, [id, s.mode]);
  return (
    <>
      <div className="title">
        <div>
          <h1>Reports</h1>
          <p>Review and download the original investigation PDF.</p>
        </div>
        {blob && (
          <Button
            onClick={() =>
              save(blob, "threatlens-" + s.mode + "-" + id + ".pdf")
            }
          >
            <FileDown />
            Download PDF
          </Button>
        )}
      </div>
      {!c && !r ? (
        <Empty title="No reports available">
          Investigate an indicator first.
        </Empty>
      ) : (
        <div className="split">
          <div className="stack">
            <Panel title="Report selection">
              <div className="body stack form">
                <label>
                  Investigation or case
                  <select
                    value={id}
                    onChange={(e) => {
                      preview(undefined);
                      pick(e.target.value);
                    }}
                  >
                    <optgroup label="Cases">
                      {s.cases.map((x) => (
                        <option key={x.id} value={x.id}>
                          {x.title} · {x.id.slice(0, 11)}
                        </option>
                      ))}
                    </optgroup>
                    <optgroup label="Investigations">
                      {s.rows.map((x) => (
                        <option key={x.id} value={x.id}>
                          {x.ioc} · {stamp(x.timestamp)}
                        </option>
                      ))}
                    </optgroup>
                  </select>
                </label>
                <div className="tools">
                  <Badge value={(r || c)!.severity} />
                  <small>{(r || c)!.confidence} confidence</small>
                </div>
                <b>{c?.title || "Indicator investigation"}</b>
                {(c?.indicators || [r!.ioc]).map((v, i) => (
                  <code key={i}>{v}</code>
                ))}
                <p>
                  {c
                    ? c.status + " · " + c.hosts.length + " affected assets"
                    : r!.kind +
                      " · " +
                      (r!.score ?? "Unscored") +
                      " · " +
                      r!.coverage +
                      " sources scored"}
                </p>
                <small>
                  {stamp(c?.updated || r?.timestamp)} · {s.mode}
                </small>
              </div>
            </Panel>
            <Panel title="Evidence package">
              <div className="body stack">
                <p>
                  PDF and JSON include matched events and available case notes.
                  Protect downloads as private data. CSV summarizes indicator
                  records.
                </p>
                {["json", "csv"].map((fmt) => (
                  <Button
                    key={fmt}
                    variant="outline"
                    onClick={() => downloads(p, target, fmt, args)}
                  >
                    <FileDown />
                    Download {fmt.toUpperCase()}
                  </Button>
                ))}
              </div>
            </Panel>
          </div>
          <Panel
            title="PDF preview"
            action={<small>{s.mode} · Original layout</small>}
          >
            {blob ? (
              <Suspense fallback="Preparing preview…">
                <Preview key={id} blob={blob} />
              </Suspense>
            ) : (
              <Empty title={error || "Generating report…"} />
            )}
          </Panel>
        </div>
      )}
    </>
  );
}

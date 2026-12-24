import { useState } from "react";
import { Button } from "@/components/ui/button";
import { FileText, Plus, Save } from "lucide-react";
import { call, type Case } from "./api";
import { Badge, Empty, Entity, Panel, stamp, type Props } from "./common";

const statuses = ["Open", "Investigating", "Escalated", "Closed"];
export function Cases({
  p,
  attach,
  initial,
  report,
}: {
  p: Props;
  initial: string;
  attach: boolean;
  report: (id: string) => void;
}) {
  const [id, pick] = useState(
    attach ? "" : initial || p.state.cases[0]?.id || "",
  );
  const [status, filter] = useState(""),
    [saved, mark] = useState(false);
  const cases = p.state.cases.filter((c) => !status || c.status === status);
  const current = cases.find((c) => c.id === id);
  const select = (value: string) => {
    pick(value);
    mark(false);
  };
  function savedCase(value: string) {
    filter("");
    pick(value);
    mark(true);
  }
  return (
    <>
      <div className="title">
        <div>
          <h1>Investigation Cases</h1>
          <p>
            Session-only SQLite · Export before refreshing or closing the
            console.
          </p>
        </div>
        <Button onClick={() => select("")}>
          <Plus />
          New case
        </Button>
      </div>
      {attach && p.record && (
        <div className="callout">
          Attach {p.record.ioc} to a new case or select an existing case below.
          Save to confirm.
        </div>
      )}
      <div className="split">
        <Panel
          title="Case queue"
          action={
            <select
              aria-label="Status filter"
              value={status}
              onChange={(e) => {
                filter(e.target.value);
                select(
                  p.state.cases.find(
                    (c) => !e.target.value || c.status === e.target.value,
                  )?.id || "",
                );
              }}
            >
              <option value="">All statuses</option>
              {statuses.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          }
        >
          {cases.length ? (
            cases.map((c) => (
              <button
                className="queue"
                key={c.id}
                aria-pressed={id === c.id}
                onClick={() => select(c.id)}
              >
                <span>
                  <small>{c.id.slice(0, 11).toUpperCase()}</small>
                  <Badge value={c.severity} />
                </span>
                <b>{c.title}</b>
                <span>
                  {c.status}
                  <small>{c.indicators.length} IOCs</small>
                </span>
              </button>
            ))
          ) : (
            <Empty title="No cases in this view" />
          )}
        </Panel>
        <Panel
          title={current ? "Case details" : "Create case"}
          action={
            current && (
              <Button variant="outline" onClick={() => report(current.id)}>
                <FileText />
                Case report
              </Button>
            )
          }
        >
          {saved && (
            <p className="body" role="status">
              Case saved in this session.
            </p>
          )}
          <Editor
            key={id + String(saved)}
            p={p}
            current={current}
            attach={attach && !saved}
            saved={savedCase}
          />
        </Panel>
      </div>
    </>
  );
}
function Editor({
  p,
  current: c,
  attach,
  saved,
}: {
  p: Props;
  current?: Case;
  attach: boolean;
  saved: (v: string) => void;
}) {
  const [ids, set] = useState(
    attach && p.record && !c?.refs.includes(p.record.id) ? [p.record.id] : [],
  );
  const [status, change] = useState(c?.status || "Open");
  return (
    <form
      className="body form stack"
      onSubmit={(e) => {
        e.preventDefault();
        const values = Object.fromEntries(new FormData(e.currentTarget));
        void p.run(async () => {
          const result = await call<{ id: string }>("cases", p.state.mode, {
            ...values,
            id: c?.id || "",
            ids,
          });
          await p.refresh();
          saved(result.id);
        });
      }}
    >
      {c && (
        <>
          <div className="tools">
            <Badge value={c.severity} />
            <small>
              {c.confidence} confidence · Updated {stamp(c.updated)}
            </small>
          </div>
          <div className="snapshot">
            <small>
              Stored evidence · {c.hosts.join(", ") || "No recorded assets"}
            </small>
            {c.indicators.map((ioc, i) => (
              <code key={i}>{ioc}</code>
            ))}
          </div>
        </>
      )}
      <div className="formrow">
        <label>
          Case title
          <input
            required
            name="title"
            maxLength={120}
            defaultValue={c?.title}
          />
        </label>
        <label>
          Status
          <select
            name="status"
            value={status}
            onChange={(e) => change(e.target.value)}
          >
            {statuses.map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
        </label>
      </div>
      <details open={!c || attach}>
        <summary>
          Attach investigation snapshots ({ids.length} selected)
        </summary>
        <div className="checklist">
          {p.state.rows
            .filter((r) => !c?.refs.includes(r.id))
            .map((r) => (
              <label key={r.id}>
                <input
                  type="checkbox"
                  checked={ids.includes(r.id)}
                  onChange={(e) =>
                    set(
                      e.target.checked
                        ? [...ids, r.id]
                        : ids.filter((id) => id !== r.id),
                    )
                  }
                />
                <Entity row={r} />
                <small>{stamp(r.timestamp)}</small>
              </label>
            ))}
          {!p.state.rows.length && (
            <p>Investigate an indicator before saving.</p>
          )}
        </div>
      </details>
      <label>
        Analyst notes
        <textarea
          rows={4}
          name="notes"
          maxLength={4000}
          defaultValue={c?.notes}
        />
      </label>
      <label>
        Final disposition
        <input
          required={status === "Closed"}
          name="disposition"
          placeholder="Required when closing a case"
          maxLength={400}
          defaultValue={c?.disposition}
        />
      </label>
      <div className="tools">
        <Button disabled={p.busy || (!c && !ids.length)}>
          <Save />
          Save case
        </Button>
        <small>Up to ten records · includes current matched evidence</small>
      </div>
    </form>
  );
}

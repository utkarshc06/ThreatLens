import { createRoot } from "react-dom/client";
import { useEffect, useState, useRef } from "react";
import {
  LayoutDashboard,
  ScanSearch,
  Layers,
  Workflow,
  Crosshair,
  MonitorCheck,
  FolderOpen,
  FileText,
  Settings,
  PanelLeft,
  ChevronRight,
  Search,
  ShieldCheck,
  ArrowRight,
  AlertCircle,
  X,
  LoaderCircle,
  FlaskConical,
  Radio,
  LockKeyhole,
} from "lucide-react";
import { start, call, type State, type Detail, type Mode } from "./api";
import { pages, Providers, Panel, Empty } from "./common";
import { Investigation } from "./Investigation";
import { Cases } from "./Cases";
import { Reports } from "./Reports";
import { Bulk, ExposurePage } from "./Tables";
import { Overview } from "./Overview";
import { Button } from "@/components/ui/button";
import "./style.css";

const icons = [
  LayoutDashboard,
  ScanSearch,
  Layers,
  Workflow,
  Crosshair,
  MonitorCheck,
  FolderOpen,
  FileText,
  Settings,
];
function App() {
  function go(n: number, selectedCase = "") {
    link(false);
    request(selectedCase);
    navigate(n);
  }
  const [state, set] = useState<State>(),
    [page, navigate] = useState(0),
    [collapsed, collapse] = useState(false);
  const [attach, link] = useState(false),
    [report, request] = useState("");
  const [record, select] = useState<Detail | null>(null),
    [error, fail] = useState(""),
    [busy, working] = useState(false);
  const [query, type] = useState(""),
    [kind, detect] = useState("");
  const search = useRef<HTMLInputElement>(null);
  const mode = state?.mode ?? "Simulated";
  const live = mode === "Live";
  async function run(f: () => Promise<void>) {
    if (busy) return;
    working(true);
    fail("");
    try {
      await f();
    } catch (e) {
      fail(e instanceof Error ? e.message : "Request failed");
    } finally {
      working(false);
    }
  }
  useEffect(() => {
    void run(async () => set(await start()));
    function focus(e: KeyboardEvent) {
      if (
        e.key === "/" &&
        !["INPUT", "TEXTAREA", "SELECT"].includes(
          (e.target as Element)?.tagName,
        )
      ) {
        e.preventDefault();
        search.current?.focus();
      }
    }
    window.addEventListener("keydown", focus);
    return () => window.removeEventListener("keydown", focus);
  }, []);
  useEffect(() => {
    let active = true;
    detect("");
    const timer = setTimeout(() => {
      if (query.trim())
        call<{ kind: string }>("detect", mode, { value: query })
          .then((r) => {
            if (active) detect(r.kind);
          })
          .catch(() => {});
    }, 250);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [query, mode]);
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [page]);
  async function refresh(target: Mode = mode) {
    const s = await call<State>("state", target);
    set(s);
    if (target === mode && record) {
      select(
        s.rows.some((row) => row.id === record.id)
          ? await call<Detail>("records/" + record.id, mode)
          : null,
      );
    }
    return s;
  }
  async function open(id: string, to = page) {
    await run(async () => {
      select(await call<Detail>("records/" + id, mode));
      go(to);
    });
  }
  function investigate() {
    if (!query.trim()) {
      search.current?.focus();
      return;
    }
    if (
      live &&
      !confirm(
        "Send this indicator to configured providers? Exclude confidential data and credentials.",
      )
    )
      return;
    void run(async () => {
      const r = await call<{ id: string }>("investigate", mode, {
        value: query,
        confirm: live,
      });
      await refresh();
      select(await call<Detail>("records/" + r.id, mode));
      type("");
      go(1);
    });
  }
  function toggle() {
    void run(async () => {
      await refresh(live ? "Simulated" : "Live");
      select(null);
      type("");
      go(0);
    });
  }
  if (!state)
    return (
      <div className="empty h-screen">
        {error || "Opening local workspace…"}
        {error && <Button onClick={() => location.reload()}>Retry</Button>}
      </div>
    );
  const props = { state, record, open, go, refresh, run, busy };
  return (
    <div className={"shell " + (collapsed ? "collapsed" : "")}>
      <aside>
        <div className="logo">
          <svg
            width="32"
            height="34"
            viewBox="0 0 32 34"
            aria-hidden="true"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.3"
          >
            <path d="M16 2 29 7v9q0 10-13 16Q3 26 3 16V7Z" />
            <circle cx="15" cy="15" r="6" />
            <path d="m19 19 5 5M15 12v6m-3-3h6" />
          </svg>
          <span>
            Threat<strong>Lens</strong>
          </span>
        </div>
        <nav>
          {pages.map((name, n) => {
            const Icon = icons[n];
            return (
              <div key={name}>
                {[0, 3, 6, 8].includes(n) && (
                  <label>
                    {
                      (
                        {
                          0: "Workspace",
                          3: "Analysis",
                          6: "Operations",
                          8: "System",
                        } as Record<number, string>
                      )[n]
                    }
                  </label>
                )}
                <button
                  title={name}
                  aria-label={name}
                  aria-current={page === n ? "page" : undefined}
                  onClick={() => go(n)}
                >
                  <Icon />
                  <span>{name}</span>
                </button>
              </div>
            );
          })}
        </nav>
        <div className="local">
          <ShieldCheck />
          <div>
            Local workspace<small>ThreatLens v3.0</small>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="icon"
            aria-label="Toggle sidebar"
            onClick={() => collapse(!collapsed)}
          >
            <PanelLeft />
          </button>
          <div className="crumb">
            <span>Console</span>
            <ChevronRight size={14} />
            {pages[page]}
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              investigate();
            }}
            className="search"
          >
            <Search size={17} />
            <input
              ref={search}
              aria-label="Global IOC search"
              placeholder="Search IP, domain, URL or hash"
              maxLength={2048}
              autoComplete="off"
              spellCheck={false}
              value={query}
              onChange={(e) => type(e.target.value)}
            />
            {kind && <small>{kind}</small>}
            {query ? (
              <button title="Investigate" disabled={busy}>
                <ArrowRight size={17} />
              </button>
            ) : (
              <kbd>/</kbd>
            )}
          </form>
          <button
            className="sourceStrip"
            onClick={() => go(8)}
            aria-label="Provider configuration"
          >
            {Object.entries(state.providers).map(([key, v]) => {
              const status = live
                ? v
                : key === "ThreatFox"
                  ? "Disabled"
                  : "Simulated";
              return (
                <span key={key} title={key + " · " + status}>
                  <i
                    style={{
                      background:
                        status === "Simulated"
                          ? "#79adf1"
                          : status === "Configured"
                            ? "#43cfb0"
                            : "#647388",
                    }}
                  />
                  {(
                    {
                      VirusTotal: "VT",
                      AbuseIPDB: "AIP",
                      ThreatFox: "TF",
                    } as Record<string, string>
                  )[key] || key}
                </span>
              );
            })}
          </button>
          <button
            className={"mode " + (live ? "live" : "")}
            title="Workspace mode"
            onClick={() => go(8)}
          >
            {live ? <Radio /> : <FlaskConical />}
            <span>{live ? "Live intelligence" : "Offline demo"}</span>
          </button>
          <button
            className="icon"
            title="Provider settings"
            onClick={() => go(8)}
          >
            <Settings />
          </button>
        </header>
        {busy && (
          <div role="status" className="notice">
            <LoaderCircle className="animate-spin" />
            {live ? "Processing request…" : "Processing locally…"}
          </div>
        )}
        {error && (
          <div role="alert" className="notice error">
            <AlertCircle />
            {error}
            <button onClick={() => fail("")} aria-label="Dismiss">
              <X />
            </button>
          </div>
        )}
        <div className="content" key={mode}>
          {live && (
            <div className="callout">
              Live mode · Searching or running a batch sends indicators to
              configured providers. Keep confidential values out of searches.
            </div>
          )}
          {page === 0 ? (
            <Overview
              {...props}
              load={() =>
                run(async () => {
                  const s = await call<State>("scenario", mode, {});
                  set(s);
                  select(await call<Detail>("records/" + s.rows[0].id, mode));
                })
              }
            />
          ) : page === 2 ? (
            <Bulk p={props} />
          ) : page === 5 ? (
            <ExposurePage p={props} />
          ) : [1, 3, 4].includes(page) ? (
            <Investigation
              key={record?.id}
              p={props}
              page={page}
              attach={() => {
                go(6);
                link(true);
              }}
              report={() => {
                go(7);
                request(record?.id || "");
              }}
            />
          ) : page === 6 ? (
            <Cases
              p={props}
              initial={report}
              attach={attach}
              report={(id) => {
                go(7);
                request(id);
              }}
            />
          ) : page === 7 ? (
            <Reports p={props} initial={report} />
          ) : page === 8 ? (
            <>
              <h1>Settings</h1>
              <div className="two">
                <Panel title="Intelligence mode">
                  <div className="body stack">
                    <b>
                      {live
                        ? "Live intelligence"
                        : "Offline demo · Simulated intelligence"}
                    </b>
                    <p>
                      Only listed training indicators have synthetic evidence.
                      Other inputs return Unknown. Live searches disclose the
                      submitted value to configured providers.
                    </p>
                    {state.liveAllowed ? (
                      <Button onClick={toggle} disabled={busy}>
                        Switch to {live ? "offline demo" : "live intelligence"}
                      </Button>
                    ) : (
                      <p>
                        Set THREATLENS_LIVE=1 in the server environment and
                        restart to enable live mode.
                      </p>
                    )}
                  </div>
                </Panel>
                <Panel title="Server credentials">
                  <Providers state={{ ...state, mode: "Live" }} />
                  <p className="body">
                    Presence only. No connectivity check. ThreatFox requires
                    separate authorization and THREATLENS_THREATFOX=1.
                  </p>
                </Panel>
              </div>
              <Panel title="Privacy and storage">
                <div className="body flex gap-3">
                  <LockKeyhole />
                  <p>
                    SQLite history, cases and local matches stay in process
                    memory. Reloading opens a new workspace. Export before
                    leaving. API keys stay on the server.
                  </p>
                </div>
              </Panel>
            </>
          ) : (
            <>
              <h1>{pages[page]}</h1>
              <Empty title={record?.ioc || "No record selected"}>
                <Button onClick={() => search.current?.focus()}>
                  Search an indicator
                </Button>
              </Empty>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);

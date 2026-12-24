import cytoscape from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { Maximize2, Minus, Plus } from "lucide-react";
import { Empty, Panel, short, stamp } from "./common";
import type { Detail, Edge } from "./api";
const glyphs: Record<string, string> = {
  IP: "M2 4h20v6H2z M2 14h20v6H2z M6 7h1 M6 17h1",
  domain:
    "M2 12h20 M12 2a10 10 0 1 1 0 20a10 10 0 1 1 0-20 M12 2q-9 10 0 20q9-10 0-20",
  URL: "M10 14l4-4 M8 10l-4 4a4 4 0 0 0 6 6l4-4 M16 14l4-4a4 4 0 0 0-6-6l-4 4",
  ASN: "M12 8V4M5 16v-4h14v4M12 12V8 M2 16h6v5H2z M16 16h6v5h-6z M9 2h6v5H9z",
  Report: "M5 2h14v20H5z M8 7h8 M8 12h8 M8 17h5",
  Hash: "M9 3 5 21M19 3l-4 18M3 9h19M2 15h19",
};
function node(value: string, kind: string) {
  const type = kind.startsWith("IP") ? "IP" : kind in glyphs ? kind : "Hash";
  const color = (
    {
      IP: "#76afff",
      domain: "#53dbc0",
      URL: "#c59dff",
      ASN: "#ffc46f",
      Report: "#ed8fac",
      Hash: "#80d8ef",
    } as Record<string, string>
  )[type];
  const svg =
    '<svg xmlns="http://www.w3.org/2000/svg" width="26" height="26" viewBox="0 0 24 24"><path d="' +
    glyphs[type] +
    '" fill="none" stroke="' +
    color +
    '" stroke-width="1.8"/></svg>';
  return {
    data: {
      id: value,
      label: short(value, 31),
      kind,
      color,
      img: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg),
    },
  };
}
export default function Graph({ r }: { r: Detail }) {
  const el = useRef<HTMLDivElement>(null),
    core = useRef<cytoscape.Core | null>(null);
  const [source, filter] = useState("All sources"),
    [selected, pick] = useState(r.ioc);
  const all = r.neighbors ?? r.edges;
  const edges = all.filter(
    (e) => source === "All sources" || e.source === source,
  );
  const links = edges.filter(
    (e) => e.target === selected || e.origin === selected,
  );
  useEffect(() => {
    if (!el.current || !edges.length) return;
    const nodes = new Map([[r.ioc, node(r.ioc, r.kind)]]);
    edges.forEach((e) => {
      nodes.set(e.origin, node(e.origin, e.originKind || r.kind));
      nodes.set(e.target, node(e.target, e.kind));
    });
    const cy = cytoscape({
      container: el.current!,
      elements: [
        ...nodes.values(),
        ...edges.map((e, i) => ({
          data: {
            id: "edge-" + i,
            source: e.origin,
            target: e.target,
            label: e.relationship,
          },
        })),
      ],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            color: "#d8e6f6",
            "text-margin-y": -8,
            "font-size": 12,
            "font-family": "IBM Plex Mono,monospace",
            width: 48,
            height: 48,
            "background-color": "#142535",
            "border-width": 2,
            "border-color": "data(color)",
            "background-image": "data(img)",
            "background-fit": "none",
            "text-background-color": "#101922",
            "text-background-opacity": 1,
            "text-background-padding": "3px",
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 4,
            "background-color": "#284453",
            "overlay-opacity": 0.09,
            "overlay-color": "#63dfcf",
          },
        },
        {
          selector: "edge",
          style: {
            label: "data(label)",
            "text-rotation": "autorotate",
            "curve-style": "bezier",
            "target-arrow-shape": "triangle",
            "target-arrow-color": "#54718c",
            "line-color": "#455e76",
            width: 1.5,
            color: "#b0c2d6",
            "font-size": 11,
            "text-background-color": "#0e1823",
            "text-background-opacity": 1,
            "text-background-padding": "3px",
          },
        },
      ],
      layout: { name: "preset" },
      minZoom: 0.04,
      maxZoom: 3,
    });
    const hub = cy.nodes().sort((a, b) => b.degree() - a.degree())[0];
    const other = cy.nodes().filter((n) => n.id() !== hub.id());
    hub.position({ x: 0, y: 0 });
    cy.getElementById(r.ioc).select();
    other.forEach((n, i) => {
      const a = (i * 2 * Math.PI) / other.length + 0.42;
      n.position({
        x: Math.cos(a) * Math.max(285, other.length * 42),
        y: Math.sin(a) * Math.max(195, other.length * 34),
      });
    });
    cy.on("tap", "node", (evt) => pick(evt.target.id()));
    cy.on("tap", "edge", (evt) => pick(evt.target.target().id()));
    const fit = () => {
      cy.resize();
      cy.fit(undefined, 34);
    };
    const observer = new ResizeObserver(fit);
    observer.observe(el.current);
    fit();
    core.current = cy;
    return () => {
      observer.disconnect();
      cy.destroy();
    };
  }, [r, source]);
  function zoom(scale: number) {
    const c = core.current;
    if (c)
      c.zoom({
        level: c.zoom() * scale,
        renderedPosition: { x: c.width() / 2, y: c.height() / 2 },
      });
  }
  if (!all.length)
    return (
      <Empty title="No sourced relationships">
        Try 192.0.2.42 in offline mode. No automatic pivots are performed.
      </Empty>
    );
  return (
    <div className="graphlayout">
      <Panel
        title="Evidence graph"
        action={
          <div className="tools">
            <select
              aria-label="Source filter"
              value={source}
              onChange={(e) => {
                filter(e.target.value);
                pick(r.ioc);
              }}
            >
              {["All sources", ...new Set(all.map((e) => e.source))].map(
                (x) => (
                  <option key={x}>{x}</option>
                ),
              )}
            </select>
            <button title="Zoom in" onClick={() => zoom(1.25)}>
              <Plus />
            </button>
            <button title="Zoom out" onClick={() => zoom(0.8)}>
              <Minus />
            </button>
            <button
              title="Fit graph"
              onClick={() => core.current?.fit(undefined, 34)}
            >
              <Maximize2 />
            </button>
          </div>
        }
      >
        <div className="cy" ref={el} />
        <div className="foot">
          {edges.length} sourced links · Drag nodes or pan the workspace ·
          Scroll to zoom
        </div>
      </Panel>
      <Panel title="Entity inspector">
        <div className="body stack">
          <code>{selected}</code>
          <small>Direct observations · {links.length}</small>
          {links.map((e: Edge, i) => (
            <button
              className="edge"
              key={i}
              onClick={() => {
                const id = e.target === selected ? e.origin : e.target;
                pick(id);
                core.current?.nodes().unselect();
                core.current?.getElementById(id).select();
              }}
            >
              <b>{e.relationship}</b>
              <code>{e.target === selected ? e.origin : e.target}</code>
              <small>
                {e.source} · {e.time ? stamp(e.time) : "Undated"}
              </small>
            </button>
          ))}
          {!links.length && <p>Select an entity to inspect its evidence.</p>}
        </div>
      </Panel>
    </div>
  );
}

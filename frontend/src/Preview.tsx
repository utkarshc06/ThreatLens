import { useEffect, useRef, useState } from "react";
import { getDocument, GlobalWorkerOptions } from "pdfjs-dist";
import worker from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { ChevronLeft, ChevronRight } from "lucide-react";
GlobalWorkerOptions.workerSrc = worker;
export default function Preview({ blob }: { blob: Blob }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [page, move] = useState(1),
    [count, total] = useState(0),
    [error, fail] = useState(false);
  useEffect(() => {
    let active = true,
      task: ReturnType<typeof getDocument> | undefined;
    async function draw() {
      const data = await blob.arrayBuffer();
      if (!active) return;
      task = getDocument({ data, useSystemFonts: true });
      const pdf = await task.promise;
      if (!active) return;
      total(pdf.numPages);
      const sheet = await pdf.getPage(page);
      if (!active || !canvas.current) return;
      const viewport = sheet.getViewport({ scale: 1.65 });
      const c = canvas.current;
      c.width = viewport.width;
      c.height = viewport.height;
      await sheet.render({ canvas: c, viewport }).promise;
    }
    draw().catch(() => {
      if (active) fail(true);
    });
    return () => {
      active = false;
      void task?.destroy();
    };
  }, [blob, page]);
  return error ? (
    <p className="body">
      Preview unavailable. Download the original PDF to view it.
    </p>
  ) : (
    <>
      <div className="foot tools">
        <button
          disabled={page <= 1}
          aria-label="Previous PDF page"
          onClick={() => move(page - 1)}
        >
          <ChevronLeft />
        </button>
        Page {page} / {count || "…"}
        <button
          disabled={page >= count}
          aria-label="Next PDF page"
          onClick={() => move(page + 1)}
        >
          <ChevronRight />
        </button>
      </div>
      <div className="preview">
        <canvas ref={canvas} />
      </div>
    </>
  );
}

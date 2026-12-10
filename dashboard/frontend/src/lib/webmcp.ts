// Browser agent tools (WebMCP, document.modelContext) in browsers that offer
// it; elsewhere nothing happens. One read-only tool for the state, one that
// moves between screens. Neither starts, cancels or changes anything.
import {useEffect, useRef} from "react";
import type {Status} from "@/api";
import {href, type Route} from "@/lib/route";

type Tool = {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {readOnlyHint: boolean; untrustedContentHint: boolean};
  execute: (input: unknown) => unknown;
};
type ModelContext = {registerTool?: (tool: Tool, options?: {signal?: AbortSignal}) => unknown};

const PAGES: Record<string, Route> = {
  overview: {name: "overview"},
  assets: {name: "assets"},
  graph: {name: "graph"},
  recommendations: {name: "latest-recommendations"},
  reports: {name: "reports"},
  operations: {name: "operations"},
  evaluations: {name: "evaluations"},
  settings: {name: "settings"},
};

export function useWebMCP(status: Status | undefined) {
  const latest = useRef(status);
  latest.current = status;
  useEffect(() => {
    const context = (document as unknown as {modelContext?: ModelContext}).modelContext;
    if (!context?.registerTool) return;
    const lifecycle = new AbortController();
    const tools: Tool[] = [
      {
        name: "read_kubeseek_status",
        title: "평가 상태 읽기",
        description: "클러스터 ID, 진행 중 평가, 마지막 평가의 경로 수(성립·판단 불가·불성립)를 읽습니다.",
        inputSchema: {type: "object", properties: {}, additionalProperties: false},
        annotations: {readOnlyHint: true, untrustedContentHint: true},
        execute: () => {
          const s = latest.current;
          if (!s) return {connected: false};
          const last = s.last_finished;
          return {
            connected: true,
            cluster_id: s.cluster_id ?? null,
            running: s.running,
            pending_changes: s.pending_changes,
            last_evaluation: last ? {id: last.id, state: last.state, finished_at: last.finished_at ?? null, paths: last.summary?.paths ?? null, assets: last.summary?.assets ?? null} : null,
          };
        },
      },
      {
        name: "navigate_kubeseek",
        title: "화면 이동",
        description: "KubeSeek 대시보드의 메뉴로 이동합니다.",
        inputSchema: {type: "object", properties: {page: {type: "string", enum: Object.keys(PAGES)}}, required: ["page"], additionalProperties: false},
        annotations: {readOnlyHint: false, untrustedContentHint: false},
        execute: async (input: unknown) => {
          const page = (input as {page?: unknown} | null)?.page;
          if (typeof page !== "string" || !PAGES[page]) throw new Error("지원하지 않는 화면입니다.");
          window.location.hash = href(PAGES[page]);
          await new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
          return {page};
        },
      },
    ];
    for (const tool of tools) {
      try {
        Promise.resolve(context.registerTool(tool, {signal: lifecycle.signal})).catch(() => {});
      } catch {
        // an older modelContext without signals: leave it
      }
    }
    return () => lifecycle.abort();
  }, []);
}

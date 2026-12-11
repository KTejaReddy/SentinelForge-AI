import type {
  AiStatus,
  DemoInfo,
  Finding,
  FindingDetail,
  HealthTools,
  Project,
  Scan,
  ScanDetail,
  ScanOptions,
  ToolStatus,
} from "../types";

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) || "";
const IS_DEMO = import.meta.env.VITE_DEMO_MODE === "true";

const DEMO_PROJECT: Project = {
  id: 1,
  name: "sample-vulnerable-web (Demo Fixture)",
  created_at: "2026-11-15T10:00:00Z",
  status: "completed",
  file_count: 18,
  language: "Node.js / Express",
} as unknown as Project;

const DEMO_FINDINGS: Finding[] = [
  {
    id: 101,
    scan_id: 1,
    title: "SQL Injection in /api/orders lookup (Demo Fixture)",
    severity: "high",
    category: "Injection",
    tool: "semgrep",
    file_path: "routes/orders.js",
    line: 42,
    status: "open",
  } as unknown as Finding,
  {
    id: 102,
    scan_id: 1,
    title: "Missing CSRF / SameSite cookie flag on session middleware (Demo Fixture)",
    severity: "medium",
    category: "Session Security",
    tool: "eslint-security",
    file_path: "middleware/session.js",
    line: 19,
    status: "open",
  } as unknown as Finding,
];

const DEMO_SCAN: ScanDetail = {
  id: 1,
  project_id: 1,
  project_name: "sample-vulnerable-web (Demo Fixture)",
  status: "completed",
  progress: 100,
  current_stage: "Static Demo Mode (Backend & Sandbox Disabled)",
  created_at: "2026-11-15T10:00:00Z",
  findings_count: DEMO_FINDINGS.length,
  findings: DEMO_FINDINGS,
} as unknown as ScanDetail;

function demoRequest<T>(path: string, init?: RequestInit): T {
  if (path === "/projects") return [DEMO_PROJECT] as unknown as T;
  if (path.startsWith("/projects/")) return DEMO_PROJECT as unknown as T;
  if (path === "/scans") return [DEMO_SCAN] as unknown as T;
  if (path.endsWith("/findings")) return DEMO_FINDINGS as unknown as T;
  if (path.endsWith("/attack-graph")) return { graph: [{ id: "entry", label: "HTTP /api/orders" }, { id: "sink", label: "SQLite Query Sink" }] } as unknown as T;
  if (path.endsWith("/report")) return { mode: "static-demo", summary: "Sample deterministic report fixture — sandbox execution is disabled in GitHub Pages demo." } as unknown as T;
  if (path.startsWith("/scans/")) return DEMO_SCAN as unknown as T;
  if (path.startsWith("/findings/") && path.endsWith("/detail")) {
    return { ...DEMO_FINDINGS[0], description: "Demonstration finding fixture. Live sandbox patching requires the local backend.", remediation: "Use parameterized prepared statements." } as unknown as T;
  }
  if (path.startsWith("/findings/")) return DEMO_FINDINGS[0] as unknown as T;
  if (path === "/demo/list") return [{ name: "vulnerable-app", label: "Sample Vulnerable Web App (Demo Fixture)" }] as unknown as T;
  if (path === "/demo/load") return DEMO_SCAN as unknown as T;
  if (path === "/tools") return [{ name: "semgrep", available: false, note: "Disabled in static demo" }, { name: "osv-scanner", available: false, note: "Disabled in static demo" }] as unknown as T;
  if (path === "/health/tools") return { ok: true, mode: "static-demo", tools: [] } as unknown as T;
  if (path === "/settings/groq") return { configured: false, model: "llama-3.3-70b-versatile", note: "AI & sandbox execution disabled in static demo" } as unknown as T;
  if (init?.method === "POST") {
    throw new Error("Static demo mode: sandbox execution, uploads, and live patching require the local backend.");
  }
  return {} as T;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (IS_DEMO) {
    return demoRequest<T>(path, init);
  }
  const res = await fetch(`${BASE}/api${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail || detail;
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  base: BASE,

  // projects
  uploadProject: (file: File, onProgress?: (pct: number) => void) =>
    new Promise<Project>((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${BASE}/api/projects/upload`);
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable && onProgress) onProgress(Math.round((e.loaded / e.total) * 100));
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(JSON.parse(xhr.responseText));
        } else {
          try {
            reject(new Error(JSON.parse(xhr.responseText).detail || "upload failed"));
          } catch {
            reject(new Error(`upload failed (${xhr.status})`));
          }
        }
      };
      xhr.onerror = () => reject(new Error("network error during upload"));
      const form = new FormData();
      form.append("file", file);
      xhr.send(form);
    }),

  listProjects: () => request<Project[]>("/projects"),
  getProject: (id: number) => request<Project>(`/projects/${id}`),

  // scans
  startScan: (projectId: number, options: ScanOptions) =>
    request<Scan>("/projects/" + projectId + "/scan", { method: "POST", body: JSON.stringify({ project_id: projectId, options }) }),
  listScans: () => request<Scan[]>("/scans"),
  getScan: (id: number) => request<ScanDetail>(`/scans/${id}`),
  stopScan: (id: number) => request<{ ok: boolean }>(`/scans/${id}/stop`, { method: "POST" }),
  scanFindings: (id: number) => request<Finding[]>(`/scans/${id}/findings`),
  scanReport: (id: number) => request<Record<string, unknown>>(`/scans/${id}/report`),
  scanGraph: (id: number) => request<{ graph: Array<Record<string, unknown>> }>(`/scans/${id}/attack-graph`),

  // findings
  getFinding: (id: number) => request<Finding>(`/findings/${id}`),
  getFindingDetail: (id: number) => request<FindingDetail>(`/findings/${id}/detail`),
  repairFinding: (id: number) => request<{ ok: boolean }>(`/findings/${id}/repair`, { method: "POST" }),
  verifyFinding: (id: number) => request<{ ok: boolean }>(`/findings/${id}/verify`, { method: "POST" }),

  // settings / misc
  groqStatus: () => request<AiStatus>("/settings/groq"),
  saveGroq: (body: { api_key?: string; model?: string; max_tokens?: number; temperature?: number }) =>
    request<AiStatus>("/settings/groq", { method: "POST", body: JSON.stringify(body) }),
  testGroq: (body: { api_key?: string; model?: string }) => request<{ ok: boolean; message: string; model: string; latency_ms: number }>("/settings/groq/test", { method: "POST", body: JSON.stringify(body) }),
  tools: () => request<ToolStatus[]>("/tools"),
  healthTools: () => request<HealthTools>("/health/tools"),
  listDemos: () => request<DemoInfo[]>("/demo/list"),
  loadDemo: (name?: string) => request<Scan>("/demo/load", { method: "POST", body: JSON.stringify({ name: name ?? "vulnerable-app" }) }),

  downloadUrl: (scanId: number, kind: "original" | "patched" | "reports") => `${BASE}/api/scans/${scanId}/download/${kind}`,
};

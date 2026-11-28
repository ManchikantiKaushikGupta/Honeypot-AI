import { NextRequest, NextResponse } from "next/server";

const ALLOWED_ROOT_SEGMENTS = new Set([
  "health",
  "llm",
  "terminal",
  "sessions",
  "deception",
  "classification",
  "cti",
  "progressions",
  "memory",
  "dashboard",
  "monitoring",
  "analytics",
]);

function getBackendBaseUrl(): string {
  const configured =
    process.env.BACKEND_API_URL ||
    (process.env.BACKEND_URL ? `${process.env.BACKEND_URL.replace(/\/+$/, "")}/api/v1` : "") ||
    "http://127.0.0.1:8000/api/v1";
  return configured.replace(/\/+$/, "");
}

async function handleProxy(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const { path } = await context.params;

  if (!path || path.length === 0) {
    return NextResponse.json({ detail: "Missing backend endpoint path." }, { status: 400 });
  }

  const rootSegment = path[0];
  if (!ALLOWED_ROOT_SEGMENTS.has(rootSegment)) {
    return NextResponse.json({ detail: `Endpoint group '${rootSegment}' is not permitted.` }, { status: 403 });
  }

  if (path.some((segment) => segment === ".." || segment.includes("\\") || segment.includes("\0"))) {
    return NextResponse.json({ detail: "Invalid path segment." }, { status: 400 });
  }

  const encodedPath = path.map((segment) => encodeURIComponent(segment)).join("/");
  const search = request.nextUrl.search || "";
  const targetUrl = `${getBackendBaseUrl()}/${encodedPath}${search}`;

  const headers = new Headers();
  const contentType = request.headers.get("content-type");
  if (contentType) {
    headers.set("Content-Type", contentType);
  }
  headers.set("Accept", "application/json");

  // Inject administrator API key exclusively on the server side.
  const adminKey = process.env.ADMIN_API_KEY;
  if (adminKey && adminKey.trim().length > 0) {
    headers.set("X-API-Key", adminKey.trim());
  }

  const isModelLoad = encodedPath === "llm/model" && request.method === "POST";
  const isEmbeddingOp =
    rootSegment === "memory" ||
    encodedPath.endsWith("/curate") ||
    encodedPath.endsWith("/complete");
  const timeoutMs = isModelLoad ? 185_000 : isEmbeddingOp ? 95_000 : 35_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const body =
      request.method !== "GET" && request.method !== "HEAD"
        ? await request.text()
        : undefined;

    const upstream = await fetch(targetUrl, {
      method: request.method,
      headers,
      body: body && body.length > 0 ? body : undefined,
      signal: controller.signal,
      cache: "no-store",
    });

    const upstreamContentType = upstream.headers.get("content-type") || "application/json";
    const upstreamCacheControl = upstream.headers.get("cache-control");
    const responseHeaders: Record<string, string> = {
      "Content-Type": upstreamContentType,
      "Cache-Control": upstreamCacheControl || "no-store",
    };

    return new NextResponse(upstream.body, {
      status: upstream.status,
      headers: responseHeaders,
    });
  } catch (err) {
    const isAbort = err instanceof Error && err.name === "AbortError";
    return NextResponse.json(
      {
        detail: isAbort
          ? "Request to FastAPI backend timed out."
          : "FastAPI backend is unreachable. Ensure uvicorn is running on port 8000.",
        unreachable: !isAbort,
      },
      { status: isAbort ? 504 : 503 }
    );
  } finally {
    clearTimeout(timer);
  }
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  return handleProxy(request, context);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  return handleProxy(request, context);
}

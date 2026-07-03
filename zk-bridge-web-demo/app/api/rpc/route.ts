// app/api/rpc/route.ts
// Proxies JSON-RPC requests to the destination chain.
// DEST_RPC_URL has no NEXT_PUBLIC_ prefix — it lives only on the server
// and is never included in the client bundle.

import { NextRequest, NextResponse } from "next/server";

const DEST_RPC_URL = process.env.DEST_RPC_URL ?? "";

// The key is hidden, but the route is public — restrict it to the read-only
// methods the UI needs so a leaked endpoint can't be used for arbitrary RPC.
// (This is a coarse safeguard; add rate limiting before any public deploy.)
const ALLOWED_METHODS = new Set([
  "eth_chainId",
  "eth_blockNumber",
  "eth_getBlockByNumber",
  "eth_call",
  "eth_getLogs",
  "eth_getTransactionReceipt",
]);

function methodAllowed(call: unknown): boolean {
  return (
    typeof call === "object" &&
    call !== null &&
    typeof (call as { method?: unknown }).method === "string" &&
    ALLOWED_METHODS.has((call as { method: string }).method)
  );
}

export async function POST(req: NextRequest) {
  if (!DEST_RPC_URL) {
    return NextResponse.json(
      { error: "DEST_RPC_URL not configured" },
      { status: 500 },
    );
  }

  try {
    const body = await req.json();

    // Accept a single call or a JSON-RPC batch; every entry must be allow-listed.
    const calls = Array.isArray(body) ? body : [body];
    if (calls.length === 0 || !calls.every(methodAllowed)) {
      return NextResponse.json(
        { error: "method not allowed" },
        { status: 403 },
      );
    }

    const upstream = await fetch(DEST_RPC_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    const data = await upstream.json();
    return NextResponse.json(data, { status: upstream.status });
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "Proxy error";
    return NextResponse.json({ error: msg }, { status: 502 });
  }
}

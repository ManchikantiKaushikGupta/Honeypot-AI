import { NextResponse } from "next/server";

export async function GET() {
  const adminKeyConfigured = Boolean(process.env.ADMIN_API_KEY?.trim());
  return NextResponse.json(
    {
      adminKeyConfigured,
      proxyMode: true,
    },
    {
      headers: {
        "Cache-Control": "no-store",
      },
    }
  );
}

import { connection } from "next/server";
import { checkApiStatus } from "@/lib/status";

export async function GET() {
  await connection();
  const snapshot = await checkApiStatus();
  return Response.json(snapshot, {
    headers: {
      "Cache-Control": "no-store",
    },
  });
}

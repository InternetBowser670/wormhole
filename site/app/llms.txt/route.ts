import { buildLlmsTxt } from "@/lib/docs";

export async function GET() {
  const body = await buildLlmsTxt();
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
}

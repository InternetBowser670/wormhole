import { buildLlmsFullTxt } from "@/lib/docs";

export async function GET() {
  const body = await buildLlmsFullTxt();
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
}

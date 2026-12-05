import { notFoundApiResponse } from "@/lib/api-error";

async function respond(
  request: Request,
  context: { params: Promise<{ slug: string[] }> },
  headOnly = false,
) {
  const { slug } = await context.params;
  const pathname = `/api/${slug.join("/")}`;
  return notFoundApiResponse(pathname, undefined, undefined, headOnly || request.method === "HEAD");
}

export function GET(request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(request, context);
}

export function HEAD(request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(request, context, true);
}

export function POST(request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(request, context);
}

export function PUT(request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(request, context);
}

export function PATCH(request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(request, context);
}

export function DELETE(request: Request, context: { params: Promise<{ slug: string[] }> }) {
  return respond(request, context);
}

// Reuses the module-level client instead of creating one per request.
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const session = await auth();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const posts = await prisma.post.findMany({ where: { authorId: session.user.id }, take: 20 });
  return Response.json(posts);
}

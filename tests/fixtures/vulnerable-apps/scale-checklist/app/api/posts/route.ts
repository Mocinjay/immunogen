// #1: a fresh PrismaClient (and its connection pool) on every request.
import { PrismaClient } from "@prisma/client";

export async function GET() {
  const prisma = new PrismaClient();
  const posts = await prisma.post.findMany({ take: 20 });
  return Response.json(posts);
}

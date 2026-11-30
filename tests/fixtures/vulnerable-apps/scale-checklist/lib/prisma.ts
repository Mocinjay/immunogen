// #1: Prisma on Vercel talking to Supabase's direct connection (port 5432).
import { PrismaClient } from "@prisma/client";

export const prisma = new PrismaClient();

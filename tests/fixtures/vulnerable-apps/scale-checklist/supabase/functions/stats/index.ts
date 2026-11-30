// #1: an Edge Function using the direct SUPABASE_DB_URL.
import postgres from "https://deno.land/x/postgresjs@v3.4.4/mod.js";

const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!);

Deno.serve(async () => Response.json(await sql`select count(*) from public.todos`));

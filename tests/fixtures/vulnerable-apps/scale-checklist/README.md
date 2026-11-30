# scale-checklist (vulnerable fixture)

The first two items of "10 things that break at 10,000 users", one file per mistake. The safe twin is `clean-apps/scale-checklist-clean`.

| # | What breaks | File | Expected rule |
|---|---|---|---|
| 1 | Serverless functions connect straight to Postgres (no pooler) | `lib/prisma.ts`, `supabase/functions/stats/index.ts` | SCALE-01 |
| 1 | A database client is created on every request | `app/api/posts/route.ts` | SCALE-02 |
| 1 | Transaction-mode pooler with prepared statements still on | `lib/analytics-db.ts` | SCALE-03 |
| 2 | RLS policy filters on a column with no index | `supabase/migrations/0001_todos.sql` | SCALE-04 |
| 2 | Foreign keys with no index (SQL and Prisma) | `supabase/migrations/0001_todos.sql`, `prisma/schema.prisma` | SCALE-05 |

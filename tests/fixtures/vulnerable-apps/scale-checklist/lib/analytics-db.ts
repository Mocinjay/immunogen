// #1: through the transaction pooler, but postgres.js still prepares statements.
import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";

const client = postgres(process.env.ANALYTICS_DATABASE_URL!);
export const analytics = drizzle(client);

// Transaction pooler + prepare: false.
import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";

const client = postgres(process.env.ANALYTICS_DATABASE_URL!, { prepare: false, max: 1 });
export const analytics = drizzle(client);

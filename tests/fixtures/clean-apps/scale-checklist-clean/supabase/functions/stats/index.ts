// supabase-js goes through the REST API, which is already pooled.
import { createClient } from "npm:@supabase/supabase-js@2";

const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);

Deno.serve(async () => Response.json(await supabase.from("todos").select("id", { count: "exact", head: true })));

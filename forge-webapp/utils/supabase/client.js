import { createBrowserClient } from "@supabase/ssr";
import { publicConfig } from "./config";

export function createClient() {
  const settings = publicConfig();
  if (!settings) throw new Error("Set the public Supabase URL and publishable key.");
  return createBrowserClient(settings.url, settings.key);
}

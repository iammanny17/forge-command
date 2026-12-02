import { redirect } from "next/navigation";
import { serverConfig } from "../utils/supabase/config";
import { ownsWorkspace } from "./cli-login/workspace";
import { createClient } from "../utils/supabase/server";

export async function verifiedAccount() {
  const settings = serverConfig();
  if (!settings) return null;
  const client = await createClient(settings);
  const { data: { user }, error } = await client.auth.getUser();
  if (error || !user?.email_confirmed_at) {
    return null;
  }
  return { user, client, provider: settings.url };
}

export async function verifiedOwner() {
  const account = await verifiedAccount();
  return account && await ownsWorkspace(account) ? account : null;
}

export async function requireAccount() {
  const account = await verifiedAccount();
  if (!account) redirect("/login");
  return account;
}

export async function clearSession() {
  const client = await createClient(undefined, true);
  if (client) await client.auth.signOut({ scope: "local" });
}

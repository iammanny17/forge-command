import { ReturnToCli } from "../cli-auth/return-to-cli";
import { pendingHostedLogin } from "../cli-auth/handoff";
import Link from "next/link";
import { browserTicket } from "../cli-login/workspace";
import { redirect } from "next/navigation";
import { serverConfig } from "../../utils/supabase/config";
import { createClient } from "../../utils/supabase/server";

async function signIn(form) {
  "use server";
  const settings = serverConfig();
  if (!settings) redirect("/login?error=setup");
  const email = String(form.get("email") ?? "").trim().toLowerCase();
  const password = form.get("password");
  if (!email || typeof password !== "string" || !password) {
    redirect("/login?error=credentials");
  }
  const client = await createClient(settings, true);
  const { error } = await client.auth.signInWithPassword({ email, password });
  if (error) redirect(error.status >= 500 ? "/login?error=offline" : "/login?error=credentials");
  if (await pendingHostedLogin()) redirect("/login?status=cli-ready");
  redirect(await browserTicket() ? "/cli-login" : "/");
}

const errors = {
  credentials: "Sign-in failed. Check your email and password.",
  offline: "Supabase Auth is unavailable.",
  setup: "Configure Supabase Auth before signing in.",
  confirmation: "Forge could not confirm this link. Open the latest link in the browser you used to sign up, or sign in if you already confirmed your email.",
};

export default async function Login({ searchParams }) {
  const { error, status } = await searchParams;
  const configured = Boolean(serverConfig());
  const hostedLogin = await pendingHostedLogin();
  return <main className="login">
    <p className="eyebrow">Project Forge</p>
    <h1>Sign in</h1>
    {status === "cli-ready" && hostedLogin ? <ReturnToCli /> : configured ? <form action={signIn}>
      <label>Email<input name="email" type="email" autoComplete="username" required /></label>
      <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
      <button>Sign in</button>
    </form> : <p>Set the Supabase URL and publishable key in <code>forge-webapp/.env.local</code>.</p>}
    {hostedLogin && <p>Sign in to connect Forge CLI to your account.</p>}
    {status === "confirmed" && <p role="status">Email confirmed. {hostedLogin ?
      <Link href="/cli-auth/complete">Continue to CLI</Link> : await browserTicket() ?
      <><Link href="/cli-login">Continue to CLI</Link> or <Link href="/">open your dashboard</Link>.</> :
      <Link href="/">Open your dashboard</Link>}</p>}
    <p><Link href="/install">Install Forge CLI</Link></p>
    {configured && <p>New to Forge? <Link href="/signup">Create account</Link></p>}
    {typeof error === "string" && Object.hasOwn(errors, error) && <p role="alert">{errors[error]}</p>}
  </main>;
}

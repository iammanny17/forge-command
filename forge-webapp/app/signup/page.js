import Link from "next/link";
import { redirect } from "next/navigation";
import { confirmationUrl, serverConfig } from "../../utils/supabase/config";
import { createClient } from "../../utils/supabase/server";

const minimumPasswordLength = 8;

async function signUp(form) {
  "use server";
  const settings = serverConfig();
  if (!settings) redirect("/signup?error=setup");
  const email = String(form.get("email") ?? "").trim().toLowerCase();
  const password = form.get("password");
  if (!email || !email.includes("@")) redirect("/signup?error=email");
  if (typeof password !== "string" || password.length < minimumPasswordLength ||
      password !== form.get("confirmPassword")) redirect("/signup?error=password");

  let authSettings;
  try {
    const response = await fetch(new URL("/auth/v1/settings", settings.url), {
      headers: { apikey: settings.key },
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (response.ok) authSettings = await response.json();
  } catch {
    // An unavailable settings endpoint is handled below.
  }
  if (!authSettings) redirect("/signup?error=offline");
  if (authSettings.mailer_autoconfirm !== false || authSettings.disable_signup === true) {
    redirect("/signup?error=confirmation-required");
  }

  const client = await createClient(settings, true);
  const { data, error } = await client.auth.signUp({
    email,
    password,
    options: { emailRedirectTo: confirmationUrl() },
  });
  if (error?.code === "signup_disabled") redirect("/signup?error=confirmation-required");
  if (error?.code === "weak_password") redirect("/signup?error=weak-password");
  if (error?.status === 429) redirect("/signup?error=rate-limit");
  if (error) redirect("/signup?error=failed");
  if (data.session) {
    await client.auth.signOut({ scope: "local" });
    redirect("/signup?error=confirmation-required");
  }
  redirect("/signup?status=check-email");
}

const errors = {
  setup: "Configure Supabase before creating an account.",
  email: "Enter a valid email address.",
  password: "Use at least eight characters and enter the same password twice.",
  "weak-password": "Choose a stronger password that meets your Supabase project's requirements.",
  offline: "Forge could not check whether email confirmation is enabled.",
  "confirmation-required": "Enable email sign-ups and Confirm email in your Supabase project.",
  "rate-limit": "Supabase limited email requests. Wait a moment and try again.",
  failed: "Account creation failed. Try again, or sign in if you already have an account.",
};

export default async function Signup({ searchParams }) {
  const { error, status } = await searchParams;
  const configured = Boolean(serverConfig());
  return <main className="login">
    <p className="eyebrow">Project Forge</p>
    <h1>Create account</h1>
    {status === "check-email" ?
      <p role="status">If the address is eligible, Supabase will send a confirmation link. Open it in the browser you used to sign up. If you already have an account, sign in below.</p> :
      configured ? <form action={signUp}>
        <label>Email<input name="email" type="email" autoComplete="username" required /></label>
        <label>Password<input name="password" type="password" autoComplete="new-password" minLength={minimumPasswordLength} required /></label>
        <label>Confirm password<input name="confirmPassword" type="password" autoComplete="new-password" minLength={minimumPasswordLength} required /></label>
        <button>Create account</button>
      </form> : <p>Set the Supabase URL and publishable key in <code>forge-webapp/.env.local</code>.</p>}
    {typeof error === "string" && Object.hasOwn(errors, error) && <p role="alert">{errors[error]}</p>}
    <p><Link href="/login">Back to sign in</Link></p>
  </main>;
}

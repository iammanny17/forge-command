import Link from "next/link";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { verifiedAccount } from "../auth";
import { approveWorkspace, browserTicket, ticketCookie } from "./workspace";

async function approve() {
  "use server";
  const account = await verifiedAccount();
  if (!account) redirect("/login");
  const pending = await browserTicket();
  if (!pending) redirect("/cli-login?error=expired");
  if (!await approveWorkspace(account, pending)) redirect("/cli-login?error=account");
  (await cookies()).delete(ticketCookie);
  redirect("/cli-login?status=approved");
}

export default async function CliLogin({ searchParams }) {
  const { status, error } = await searchParams;
  const [account, pending] = await Promise.all([verifiedAccount(), browserTicket()]);
  return <main className="login">
    <p className="eyebrow">Forge / CLI</p>
    <h1>Connect Forge CLI</h1>
    {status === "approved" ? <p role="status">CLI sign-in approved. Return to your terminal.</p> :
      error === "account" ? <p role="alert">This workspace belongs to another account. Sign out and use that account.</p> :
      !pending ? <p>Run <code>forge login</code> in your workspace to start a new sign-in.</p> :
      account ? <form action={approve}>
        <p>Connect this workspace to <strong>{account.user.email}</strong> for local reports and scan audit sync.</p>
        <button>Authorize CLI</button>
      </form> : <p><Link href="/login">Sign in</Link> or <Link href="/signup">create an account</Link> to continue.</p>}
    <p><Link href="/">Open dashboard</Link></p>
  </main>;
}

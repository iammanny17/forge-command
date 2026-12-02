import Link from "next/link";
import { ownsWorkspace } from "./cli-login/workspace";
import { AuditHistory } from "./audit-history";
import { redirect } from "next/navigation";
import { clearSession, requireAccount } from "./auth";
import { loadLocalWorkspaceBundle } from "../utils/local-reports";

export const dynamic = "force-dynamic";

async function signOut() {
  "use server";
  await clearSession();
  redirect("/login");
}

export default async function Dashboard() {
  const account = await requireAccount();
  const { user, client } = account;
  const local = Boolean(process.env.FORGE_REPORT_DIR);
  const connected = local && await ownsWorkspace(account);
  const localBundle = connected ? await loadLocalWorkspaceBundle() : null;
  const projectId = localBundle?.project?.data ?? null;

  return (
    <main>
      <header>
        <div>
          <p className="eyebrow">Project Forge</p>
          <h1>Project health</h1>
        </div>
        <div className="account-actions">
          <Link href="/install">Install Forge CLI</Link>
          <form action={signOut}>
            <button className="secondary" title={user.email}>Sign out</button>
          </form>
        </div>
      </header>
      {local && !connected && (
        <p className="http">
          Signed in as {user.email}. Run <code>forge login</code> to connect this workspace, or <Link href="/cli-login">continue CLI sign-in</Link>.
        </p>
      )}
      {!local && (
        <p className="muted">
          Projects are grouped automatically by folder. Select a project to download its latest scan report and review recent tests.
        </p>
      )}
      <AuditHistory
        client={client}
        projectId={projectId}
        sync={connected}
        localBundle={localBundle}
      />
    </main>
  );
}

import Link from "next/link";
import { publicConfig } from "../../utils/supabase/config";

export const metadata = { title: "Install Forge CLI · Project Forge" };
export const dynamic = "force-dynamic";

const source = "https://github.com/iammanny17/forge-command";

function hostedSettings() {
  const config = publicConfig();
  if (!config || !/^https:\/\/[a-z0-9-]+\.supabase\.co\/?$/.test(config.url) ||
      !/^sb_publishable_[a-zA-Z0-9_-]+$/.test(config.key)) {
    return "NEXT_PUBLIC_SUPABASE_URL=<hosted Supabase project URL>\nNEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=<publishable key>";
  }
  return `NEXT_PUBLIC_SUPABASE_URL=${config.url}\nNEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=${config.key}`;
}

const packages = [
  ["macOS (Apple silicon)", "macos-arm64"],
  ["macOS (Intel)", "macos-x64"],
  ["Linux (x64)", "linux-x64"],
  ["Windows (x64)", "windows-x64"],
];

async function releaseDownloads() {
  try {
    const response = await fetch("https://api.github.com/repos/iammanny17/forge-command/releases/latest", {
      next: { revalidate: 300 },
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok) return [];
    const release = await response.json();
    if (!/^v[0-9]+\.[0-9]+\.[0-9]+$/.test(release.tag_name) || !Array.isArray(release.assets)) return [];
    const names = new Set(release.assets.map(asset => asset.name));
    const base = `${source}/releases/download/${release.tag_name}`;
    return packages.flatMap(([label, platform]) => {
      const name = `forge-${platform}.tar.gz`;
      return names.has(name) && names.has(name + ".sha256") ?
        [{ label, download: `${base}/${name}`, checksum: `${base}/${name}.sha256` }] : [];
    });
  } catch {
    return [];
  }
}

export default async function Install() {
  const downloads = await releaseDownloads();
  return <main className="install">
    <header>
      <div><p className="eyebrow">Project Forge</p><h1>Install Forge CLI</h1></div>
      <Link href="/login">Sign in</Link>
    </header>
    <p>Install from source to scan projects on your computer and sync scan summaries to your Forge account.</p>

    {downloads.length > 0 && <section aria-label="Prebuilt CLI downloads">
      <h2>Download a prebuilt CLI</h2>
      <p>Extract the archive and place the executable on your PATH. You can sign in, scan, and open the hosted dashboard without a Rust toolchain. The optional detailed local preview still uses the source checkout and Node.js.</p>
      <ul>{downloads.map(({ label, download, checksum }) => <li key={download}>
        <a href={download}>{label}</a> · <a href={checksum}>SHA-256 checksum</a>
      </li>)}</ul>
    </section>}

    <h2>1. Build the CLI from source</h2>
    <p>Install <a href="https://git-scm.com/install/">Git</a> and <a href="https://rustup.rs/">Rust with Cargo</a>, plus the native build tools for your system.</p>
    <pre><code>{`git clone ${source}.git
cd forge-command
cargo install --path forge-cli --locked
forge --version`}</code></pre>
    <p>For an older installed copy, rerun the Cargo install command with <code>--force</code>.</p>

    <h2>2. Set up the local preview</h2>
    <p>Install <a href="https://nodejs.org/en/download">Node.js 22 or newer</a>. From the Forge checkout, install the web app dependencies.</p>
    <pre><code>npm --prefix forge-webapp ci</code></pre>
    <p>Create <code>forge-webapp/.env.local</code> with the hosted Supabase client settings.</p>
    <pre><code>{hostedSettings()}</code></pre>
    <p>Keep the Forge checkout in place after installation. The CLI uses its web app to show detailed local results. Hosted sign-in works without this setup.</p>

    <h2>3. Sign in and scan</h2>
    <p>Open a terminal in the project you want to scan. Run <code>forge login</code>. Your browser opens Forge and returns you to the terminal after sign-in.</p>
    <pre><code>forge login</code></pre>
    <p>In the same terminal, run a scan and open your hosted dashboard.</p>
    <pre><code>{`forge scan
forge preview`}</code></pre>
    <p>Use <code>forge preview --local</code> to view detailed findings and sync queued summaries. Sign in to the same Forge account if the local preview prompts you.</p>
    <p><a href={source}>View source on GitHub</a></p>
  </main>;
}

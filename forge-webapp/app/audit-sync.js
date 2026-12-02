"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

export function AuditSync() {
  const router = useRouter();
  const [status, setStatus] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    let next;
    async function sync() {
      let count = 0;
      let more = false;
      try {
        do {
          const result = await fetch("/api/scan-audit", { method: "POST", signal: controller.signal });
          if (result.status === 401) {
            setStatus("Sign in again to sync scan history.");
            return;
          }
          if (!result.ok) throw new Error();
          const batch = await result.json();
          count += batch.count;
          more = batch.more;
        } while (more && !controller.signal.aborted);
        setStatus("");
      } catch {
        if (!controller.signal.aborted) setStatus("Some scan records are still queued. Forge will retry.");
      } finally {
        if (count && !controller.signal.aborted) router.refresh();
        if (!controller.signal.aborted) next = setTimeout(sync, 30000);
      }
    }

    sync();
    return () => {
      controller.abort();
      clearTimeout(next);
    };
  }, [router]);

  return <p role="status">{status}</p>;
}

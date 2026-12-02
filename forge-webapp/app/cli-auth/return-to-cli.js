"use client";

import { useEffect } from "react";

export function ReturnToCli() {
  useEffect(() => {
    window.location.replace("/cli-auth/complete");
  }, []);
  return <p role="status">Signed in. Returning to Forge CLI. <a href="/cli-auth/complete">Continue to CLI</a></p>;
}

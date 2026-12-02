import { fileURLToPath } from "node:url";

export default {
  distDir: process.env.FORGE_CLI_PREVIEW === "1" ? ".next-forge" : ".next",
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
};

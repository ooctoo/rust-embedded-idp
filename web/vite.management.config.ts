import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { fileURLToPath } from "node:url";

export default defineConfig({
  root: "management",
  base: "./",
  plugins: [react()],
  build: {
    outDir: "../dist/management",
    emptyOutDir: true,
    rollupOptions: {
      input: ["index.html", "personal.html", "signup.html"].map(name => fileURLToPath(new URL("./management/" + name, import.meta.url))),
    },
  },
  server: { host: "127.0.0.1", port: 4179, strictPort: true },
  preview: { host: "127.0.0.1", port: 4179, strictPort: true },
});

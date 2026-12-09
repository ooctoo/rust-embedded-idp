import {defineConfig} from "vite";

export default defineConfig({
  build: {
    outDir: "redirect/dist",
    lib: { entry: {index:"redirect/index.ts", server:"redirect/server.ts"}, formats: ["es"], fileName: (_, name) => name + ".js" },
  },
});

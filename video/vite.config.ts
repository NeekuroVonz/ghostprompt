import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const at = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  root: at("."),
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@tauri-apps/api/core": at("ui/tauri.ts"), "@tauri-apps/api/event": at("ui/tauri.ts") } },
  build: { outDir: at("build"), emptyOutDir: true, rolldownOptions: { input: { film: at("index.html"), camera: at("camera.html"), ui: at("ui/index.html") } } },
});

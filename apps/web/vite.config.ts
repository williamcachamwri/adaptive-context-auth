import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/auth": "http://localhost:4000",
      "/me": "http://localhost:4000",
      "/devices": "http://localhost:4000",
      "/recovery-codes": "http://localhost:4000",
      "/audit-events": "http://localhost:4000",
      "/debug": "http://localhost:4000"
    }
  }
});

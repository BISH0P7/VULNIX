import type { CapacitorConfig } from "@capacitor/cli";
const config: CapacitorConfig = {
  appId: "dev.vulnix.security",
  appName: "VULNIX",
  webDir: "dist",
  bundledWebRuntime: false,
  android: { allowMixedContent: false }
};
export default config;
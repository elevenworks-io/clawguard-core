import { loadClawGuardConfig } from "../config.js";

export function isAllowedSkillSource(source: string): boolean {
  const cfg = loadClawGuardConfig();
  return cfg.security.skillSources.includes(source);
}

export function requiresManifest(): boolean {
  return true;
}

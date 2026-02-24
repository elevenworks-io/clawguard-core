import { loadClawGuardConfig } from "../config.js";

export function validateTokenStrength(token: string | undefined, minLength: number): void {
  if (token && token.length < minLength) {
    throw new Error(
      `ClawGuard: Auth token/password must be minimum ${minLength} characters (got ${token.length}). ` +
        `Set a stronger token via OPENCLAW_GATEWAY_TOKEN or gateway.auth.token`,
    );
  }
}

export function assertClawGuardAuth(auth: {
  mode: string;
  token: string | undefined;
  password: string | undefined;
}): void {
  const cfg = loadClawGuardConfig();

  if (!cfg.security.authRequired) {
    return;
  }

  if (auth.mode === "none") {
    throw new Error(
      "ClawGuard requires authentication. auth.mode='none' is not permitted. " +
        "Set gateway.auth.token or gateway.auth.password in your config.",
    );
  }

  if (auth.mode === "token" && auth.token) {
    validateTokenStrength(auth.token, cfg.security.minTokenLength);
  }

  if (auth.mode === "password" && auth.password) {
    validateTokenStrength(auth.password, cfg.security.minTokenLength);
  }
}

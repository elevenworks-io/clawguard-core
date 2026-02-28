import { createAnomalyMonitor } from "./anomaly-monitor.js";

let globalMonitor: ReturnType<typeof createAnomalyMonitor> | null = null;

export function getGlobalAnomalyMonitor() {
  if (!globalMonitor) {
    globalMonitor = createAnomalyMonitor();
  }
  return globalMonitor;
}

export function resetGlobalAnomalyMonitor() {
  if (globalMonitor) {
    globalMonitor.shutdown();
    globalMonitor = null;
  }
}

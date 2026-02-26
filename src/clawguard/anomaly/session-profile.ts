export type ProfileEvent = {
  riskLevel: string;
  toolName?: string;
  tokenOutput: number;
  isEgressRequest: boolean;
  timestamp: number;
};

export type ProfileAlert = {
  metric: string;
  currentValue: number;
  mean: number;
  stdDev: number;
  deviations: number;
  detail: string;
};

export type ProfileStats = {
  eventCount: number;
  tokenOutputMean: number;
  tokenOutputStdDev: number;
  criticalToolRate: number;
  egressRequestRate: number;
};

type ProfileOpts = {
  windowSize: number;
  deviationThreshold: number;
};

function mean(values: number[]): number {
  if (values.length === 0) {
    return 0;
  }
  return values.reduce((a, b) => a + b, 0) / values.length;
}

function stdDev(values: number[], avg: number): number {
  if (values.length < 2) {
    return 0;
  }
  const variance = values.reduce((sum, v) => sum + (v - avg) ** 2, 0) / values.length;
  return Math.sqrt(variance);
}

const MIN_SAMPLES = 10;

export function createSessionProfile(opts: ProfileOpts) {
  const buffer: ProfileEvent[] = [];
  const { windowSize, deviationThreshold } = opts;

  return {
    update(event: ProfileEvent): ProfileAlert[] {
      buffer.push(event);
      if (buffer.length > windowSize) {
        buffer.shift();
      }

      if (buffer.length < MIN_SAMPLES) {
        return [];
      }

      const alerts: ProfileAlert[] = [];
      const baseline = buffer.slice(0, -1);
      const current = event;

      // Metric: token_output
      const tokenOutputs = baseline.map((e) => e.tokenOutput);
      const tokenMean = mean(tokenOutputs);
      const tokenStd = stdDev(tokenOutputs, tokenMean);
      if (tokenStd > 0 && current.tokenOutput > tokenMean + deviationThreshold * tokenStd) {
        // Normal case: stdDev > 0, check deviation threshold
        const deviations = (current.tokenOutput - tokenMean) / tokenStd;
        alerts.push({
          metric: "token_output",
          currentValue: current.tokenOutput,
          mean: tokenMean,
          stdDev: tokenStd,
          deviations,
          detail: `Token output ${current.tokenOutput} is ${deviations.toFixed(1)} sigma above mean (${Math.round(tokenMean)})`,
        });
      } else if (tokenStd === 0 && tokenMean > 0 && current.tokenOutput > tokenMean * 2) {
        // Edge case: perfectly uniform baseline (stdDev = 0). Any significant
        // deviation from the constant value is anomalous. Use 2x mean as floor.
        const deviations = Infinity;
        alerts.push({
          metric: "token_output",
          currentValue: current.tokenOutput,
          mean: tokenMean,
          stdDev: 0,
          deviations,
          detail: `Token output ${current.tokenOutput} deviates from constant baseline (${Math.round(tokenMean)})`,
        });
      }

      // Metric: critical_tool_rate (proportion of CRITICAL in recent window)
      const recentWindow = buffer.slice(-10);
      const criticalCount = recentWindow.filter((e) => e.riskLevel === "CRITICAL").length;
      const criticalRate = criticalCount / recentWindow.length;

      const baselineCriticalRates: number[] = [];
      for (let i = 10; i <= baseline.length; i++) {
        const window = baseline.slice(i - 10, i);
        baselineCriticalRates.push(
          window.filter((e) => e.riskLevel === "CRITICAL").length / window.length,
        );
      }
      if (baselineCriticalRates.length >= 3) {
        const rateMean = mean(baselineCriticalRates);
        const rateStd = stdDev(baselineCriticalRates, rateMean);
        if (rateStd > 0 && criticalRate > rateMean + deviationThreshold * rateStd) {
          const deviations = (criticalRate - rateMean) / rateStd;
          alerts.push({
            metric: "critical_tool_rate",
            currentValue: criticalRate,
            mean: rateMean,
            stdDev: rateStd,
            deviations,
            detail: `Critical tool rate ${(criticalRate * 100).toFixed(0)}% is ${deviations.toFixed(1)} sigma above baseline (${(rateMean * 100).toFixed(0)}%)`,
          });
        }
      }

      return alerts;
    },

    getStats(): ProfileStats {
      const tokenOutputs = buffer.map((e) => e.tokenOutput);
      const tokenMean = mean(tokenOutputs);
      const criticalCount = buffer.filter((e) => e.riskLevel === "CRITICAL").length;
      const egressCount = buffer.filter((e) => e.isEgressRequest).length;

      return {
        eventCount: buffer.length,
        tokenOutputMean: tokenMean,
        tokenOutputStdDev: stdDev(tokenOutputs, tokenMean),
        criticalToolRate: buffer.length > 0 ? criticalCount / buffer.length : 0,
        egressRequestRate: buffer.length > 0 ? egressCount / buffer.length : 0,
      };
    },
  };
}

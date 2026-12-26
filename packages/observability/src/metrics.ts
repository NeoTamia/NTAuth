export type MetricLabels = Readonly<Record<string, string>>;

interface Sample {
  labels: MetricLabels;
  value: number;
}

interface Histogram {
  bounds: readonly number[];
  buckets: number[];
  count: number;
  labels: MetricLabels;
  sum: number;
}

export const DEFAULT_LATENCY_BUCKETS = Object.freeze([0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5]);
const METRIC_NAME = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const LABEL_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

function labelKey(labels: MetricLabels): string {
  return Object.entries(labels)
    .toSorted(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => `${key}=${value}`)
    .join("|");
}

function escapeLabel(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll("\n", "\\n").replaceAll('"', '\\"');
}

function sortedByName<T>(map: Map<string, T>): [string, T][] {
  return [...map].toSorted(([left], [right]) => left.localeCompare(right));
}

function renderLabels(labels: MetricLabels): string {
  const entries = Object.entries(labels).toSorted(([left], [right]) => left.localeCompare(right));
  if (entries.length === 0) return "";
  return `{${entries.map(([key, value]) => `${key}="${escapeLabel(value)}"`).join(",")}}`;
}

function assertNames(name: string, labels: MetricLabels): void {
  if (!METRIC_NAME.test(name)) throw new Error(`Invalid metric name: ${name}`);
  for (const key of Object.keys(labels)) if (!LABEL_NAME.test(key)) throw new Error(`Invalid label: ${key}`);
}

/** In-process Prometheus registry (text exposition format 0.0.4). */
export class MetricsRegistry {
  private readonly help = new Map<string, string>();
  private readonly counters = new Map<string, Map<string, Sample>>();
  private readonly gauges = new Map<string, Map<string, Sample>>();
  private readonly histograms = new Map<string, Map<string, Histogram>>();

  increment(name: string, help: string, labels: MetricLabels = {}, value = 1): void {
    assertNames(name, labels);
    this.help.set(name, help);
    const series = this.counters.get(name) ?? new Map<string, Sample>();
    const key = labelKey(labels);
    const sample = series.get(key) ?? { labels, value: 0 };
    sample.value += value;
    series.set(key, sample);
    this.counters.set(name, series);
  }

  set(name: string, help: string, labels: MetricLabels, value: number): void {
    assertNames(name, labels);
    this.help.set(name, help);
    const series = this.gauges.get(name) ?? new Map<string, Sample>();
    series.set(labelKey(labels), { labels, value });
    this.gauges.set(name, series);
  }

  observe(
    name: string,
    help: string,
    value: number,
    labels: MetricLabels = {},
    bounds: readonly number[] = DEFAULT_LATENCY_BUCKETS
  ): void {
    assertNames(name, labels);
    this.help.set(name, help);
    const series = this.histograms.get(name) ?? new Map<string, Histogram>();
    const key = labelKey(labels);
    const histogram = series.get(key) ?? { bounds, buckets: bounds.map(() => 0), count: 0, labels, sum: 0 };
    histogram.count += 1;
    histogram.sum += value;
    histogram.bounds.forEach((bound, index) => {
      if (value <= bound) histogram.buckets[index] = (histogram.buckets[index] ?? 0) + 1;
    });
    series.set(key, histogram);
    this.histograms.set(name, series);
  }

  /** Current value of a counter or gauge series, for tests. */
  value(name: string, labels: MetricLabels = {}): number | undefined {
    const key = labelKey(labels);
    return this.counters.get(name)?.get(key)?.value ?? this.gauges.get(name)?.get(key)?.value;
  }

  render(): string {
    const lines: string[] = [];
    for (const [name, series] of sortedByName(this.counters)) {
      lines.push(`# HELP ${name} ${this.help.get(name)}`, `# TYPE ${name} counter`);
      for (const { labels, value } of series.values()) lines.push(`${name}${renderLabels(labels)} ${value}`);
    }
    for (const [name, series] of sortedByName(this.gauges)) {
      lines.push(`# HELP ${name} ${this.help.get(name)}`, `# TYPE ${name} gauge`);
      for (const { labels, value } of series.values()) lines.push(`${name}${renderLabels(labels)} ${value}`);
    }
    for (const [name, series] of sortedByName(this.histograms)) {
      lines.push(`# HELP ${name} ${this.help.get(name)}`, `# TYPE ${name} histogram`);
      for (const histogram of series.values()) {
        histogram.bounds.forEach((bound, index) => {
          const labels = { ...histogram.labels, le: String(bound) };
          lines.push(`${name}_bucket${renderLabels(labels)} ${histogram.buckets[index] ?? 0}`);
        });
        lines.push(
          `${name}_bucket${renderLabels({ ...histogram.labels, le: "+Inf" })} ${histogram.count}`,
          `${name}_sum${renderLabels(histogram.labels)} ${histogram.sum}`,
          `${name}_count${renderLabels(histogram.labels)} ${histogram.count}`
        );
      }
    }
    return `${lines.join("\n")}\n`;
  }
}

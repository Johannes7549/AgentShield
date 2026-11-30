"use client";

import { useQuery } from "@tanstack/react-query";
import { describeError, getJson } from "../lib/api";
import type { ReliabilitySummary } from "../lib/types";
import { Empty, Mono, Notice, Panel, when } from "./ui";

function percent(value: number | null): string {
  return value === null ? "—" : `${Math.round(value * 1000) / 10}%`;
}

export function Reliability() {
  const summary = useQuery({
    queryKey: ["reliability", 60],
    queryFn: () => getJson<ReliabilitySummary>("/metrics/reliability?minutes=60"),
    refetchInterval: 30000,
  });
  const data = summary.data;
  const peak = Math.max(1, ...(data?.series ?? []).map((point) => point.completed + point.failed));

  return (
    <Panel
      title="Tool reliability, last hour"
      action={<span className="text-xs text-muted">{data?.computed_until ? `through ${when(data.computed_until)}` : ""}</span>}
    >
      {summary.isError ? <Notice>{describeError(summary.error)}</Notice> : null}
      {summary.isSuccess && data && data.tools.length === 0 ? (
        <Empty>No finished tool calls in the last hour, or the event relay is not running.</Empty>
      ) : null}
      {data && data.tools.length > 0 ? (
        <>
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted">
              <tr>
                <th className="py-2 font-medium">Tool</th>
                <th className="py-2 text-right font-medium">Calls</th>
                <th className="py-2 text-right font-medium">Succeeded</th>
                <th className="py-2 text-right font-medium">Failures</th>
                <th className="py-2 text-right font-medium">Avg ms</th>
                <th className="py-2 text-right font-medium">Max ms</th>
              </tr>
            </thead>
            <tbody>
              {data.tools.map((tool) => (
                <tr key={tool.tool_name} className="border-t border-line">
                  <td className="py-2">
                    <Mono>{tool.tool_name}</Mono>
                  </td>
                  <td className="py-2 text-right font-mono">{tool.completed + tool.failed}</td>
                  <td className={`py-2 text-right font-mono ${tool.success_rate !== null && tool.success_rate < 0.95 ? "text-amber-300" : ""}`}>
                    {percent(tool.success_rate)}
                  </td>
                  <td className="py-2 text-right text-xs text-muted">
                    {Object.entries(tool.failures).length === 0
                      ? "—"
                      : Object.entries(tool.failures)
                          .map(([kind, count]) => `${count} ${kind}`)
                          .join(", ")}
                  </td>
                  <td className="py-2 text-right font-mono">{tool.latency_ms_avg ?? "—"}</td>
                  <td className="py-2 text-right font-mono">{tool.latency_ms_max ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="mt-4 flex h-12 items-end gap-px" role="img" aria-label="Calls per minute, failures in red">
            {data.series.map((point) => {
              const total = point.completed + point.failed;
              return (
                <div
                  key={point.minute}
                  title={`${when(point.minute)}: ${point.completed} ok, ${point.failed} failed`}
                  className="flex flex-1 flex-col justify-end"
                  style={{ height: `${Math.max(8, (total / peak) * 100)}%` }}
                >
                  {point.failed > 0 ? <div className="bg-rose-400/80" style={{ height: `${(point.failed / total) * 100}%` }} /> : null}
                  <div className="flex-1 bg-accent/70" />
                </div>
              );
            })}
          </div>
        </>
      ) : null}
    </Panel>
  );
}

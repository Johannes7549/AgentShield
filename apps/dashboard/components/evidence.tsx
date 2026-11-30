"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, describeError, getJson } from "../lib/api";
import type { EvidenceRecord, Page } from "../lib/types";
import { Badge, Button, Empty, Mono, Notice, when } from "./ui";

/** Evidence bundles for one execution. Opening one verifies its hash. */
export function EvidenceList({ executionId }: { executionId: string }) {
  const [open, setOpen] = useState<string | null>(null);
  const evidence = useQuery({
    queryKey: ["evidence", executionId],
    queryFn: () => getJson<Page<EvidenceRecord>>(`/evidence?execution_id=${executionId}`),
  });
  if (evidence.isError) {
    return <Notice>{describeError(evidence.error)}</Notice>;
  }
  const items = evidence.data?.items ?? [];
  if (evidence.isSuccess && items.length === 0) {
    return <Empty>No evidence bundle yet. The event relay writes one shortly after an alert, when it is running.</Empty>;
  }
  return (
    <ul className="space-y-2">
      {items.map((item) => (
        <li key={item.id} className="rounded border border-line bg-panel p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-muted">
              <Mono>{item.event_type}</Mono> · {item.size_bytes} bytes · {when(item.created_at)}
              <span className="block">
                sha256 <Mono>{item.sha256}</Mono>
              </span>
            </span>
            <Button onClick={() => setOpen(open === item.id ? null : item.id)}>{open === item.id ? "Hide" : "Open and verify"}</Button>
          </div>
          {open === item.id ? <Bundle id={item.id} /> : null}
        </li>
      ))}
    </ul>
  );
}

function Bundle({ id }: { id: string }) {
  const bundle = useQuery({
    queryKey: ["evidence-bundle", id],
    queryFn: () => getJson<{ record: EvidenceRecord; bundle: unknown }>(`/evidence/${id}`),
    retry: false,
  });
  if (bundle.isPending) {
    return <p className="mt-2 text-xs text-muted">Reading and checking the hash…</p>;
  }
  if (bundle.isError) {
    const tampered = bundle.error instanceof ApiError && bundle.error.code === "evidence_integrity_failed";
    return (
      <Notice>
        {tampered ? "Integrity check failed: the stored object no longer matches its recorded hash. This was audited." : describeError(bundle.error)}
      </Notice>
    );
  }
  return (
    <div className="mt-3">
      <p className="mb-2 text-xs text-emerald-300">
        <Badge value="verified" /> The SHA-256 of the stored object matches the record. This read was audited.
      </p>
      <pre className="max-h-96 overflow-auto rounded border border-line bg-ink p-3 font-mono text-xs text-slate-300">
        {JSON.stringify(bundle.data.bundle, null, 2)}
      </pre>
    </div>
  );
}

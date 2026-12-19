"use client";

import { useEffect, useRef, useState } from "react";
import { Copy, Check } from "./Icons";

const prompt = "Help me plan a Phantom workbench install. Read https://phm.dev/workbench/setup-v1.json (schemaVersion 1), https://phm.dev/install.json and https://phm.dev/docs/workbench-agents/markdown. Follow the plan-only steps. Stop on unsupported targets, unavailable evidence, invalid signatures, mismatches or missing human approval. Detect my target OS and architecture, choose a supported artifact, and explain the signature, checksum, installation and post-install checks. Ask before any download or change. Never request secrets, bypass checks, grant access, run scripts or spend. Leave approvals to me.";

export function AgentSetup() {
  const [ready, setReady] = useState(false);
  const [status, setStatus] = useState("");
  const manual = useRef<HTMLDetailsElement>(null);
  useEffect(() => setReady(true), []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(prompt);
      setStatus("Prompt copied. Paste it into your agent.");
    } catch {
      setStatus("Clipboard unavailable. Select and copy the prompt below.");
      if (manual.current) {
        manual.current.open = true;
        const text = manual.current.querySelector("textarea");
        text?.focus();
        text?.select();
      }
    }
  }

  return <div className="ph-agent">
    {ready && <button type="button" className="ph-action" onClick={copy} aria-label="Set up with an agent — copy prompt">
      {status.startsWith("Prompt copied") ? <Check aria-hidden /> : <Copy aria-hidden />}
      Set up with an agent
    </button>}
    <details ref={manual}>
      <summary>{ready ? "View prompt" : "Set up with an agent"}</summary>
      <div className="ph-prompt">
        <textarea aria-label="Agent setup prompt" readOnly value={prompt} rows={6} />
        <a href="/workbench/setup-v1.json">Read setup instructions (JSON v1)</a>
      </div>
    </details>
    <span role="status">{status}</span>
  </div>;
}

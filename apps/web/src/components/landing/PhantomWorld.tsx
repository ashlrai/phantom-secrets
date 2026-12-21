"use client";

import { useEffect, useRef, type ReactNode } from "react";
import { initializePhantomWorld } from "./phantom-world";

export function PhantomWorld({ children }: { children: ReactNode }) {
  const container = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = container.current?.querySelector<HTMLElement>("#phantom-world");
    if (!root) return;
    // A keyboard user can enter the rehearsal before it intersects the viewport.
    const disclosure = root.closest("details");
    if (!disclosure) return initializePhantomWorld(root);
    let dispose: (() => void) | undefined;
    const sync = () => {
      if (disclosure.open) {
        dispose ??= initializePhantomWorld(root);
      } else {
        dispose?.();
        dispose = undefined;
      }
    };
    sync();
    disclosure.addEventListener("toggle", sync);
    return () => {
      disclosure.removeEventListener("toggle", sync);
      dispose?.();
    };
  }, []);
  return <div ref={container}>{children}</div>;
}

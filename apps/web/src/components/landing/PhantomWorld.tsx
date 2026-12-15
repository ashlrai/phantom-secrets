"use client";

import { useEffect, useRef, type ReactNode } from "react";
import { initializePhantomWorld } from "./phantom-world";

export function PhantomWorld({ children }: { children: ReactNode }) {
  const container = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = container.current?.querySelector<HTMLElement>("#phantom-world");
    if (!root) return;
    if (typeof IntersectionObserver === "undefined") return initializePhantomWorld(root);

    let dispose: (() => void) | undefined;
    const observer = new IntersectionObserver((entries) => {
      if (dispose || !entries.some((entry) => entry.isIntersecting)) return;
      dispose = initializePhantomWorld(root);
      observer.disconnect();
    }, { rootMargin: "240px" });
    observer.observe(root);
    return () => {
      observer.disconnect();
      dispose?.();
    };
  }, []);
  return <div ref={container}>{children}</div>;
}

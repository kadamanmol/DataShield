"use client";

import { type ReactNode, useEffect, useRef } from "react";

import { type EngineOptions, OrbEngine } from "@/lib/orb";

/**
 * A section with the moving orb behind its content. The orb is drawn over the child marked
 * data-node="orb"; `connect` ties strings to the other marked children. `version` names what is
 * selected: when it changes, the strings that grow are drawn again.
 */
export function OrbStage({
  connect,
  version = "",
  className,
  label,
  labelledBy,
  children,
}: {
  /** Keep its identity between renders (define it outside the component, or useCallback). */
  connect: EngineOptions["connect"];
  version?: string;
  className: string;
  label?: string;
  labelledBy?: string;
  children: ReactNode;
}) {
  const stage = useRef<HTMLElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const engine = useRef<OrbEngine | null>(null);

  useEffect(() => {
    if (!stage.current || !canvas.current) return;
    const started = new OrbEngine({ stage: stage.current, canvas: canvas.current, connect });
    engine.current = started;
    started.start();
    return () => {
      started.stop();
      engine.current = null;
    };
  }, [connect]);

  useEffect(() => {
    engine.current?.update(version);
  }, [version, children]);

  return (
    <section ref={stage} className={`stage ${className}`} aria-label={label} aria-labelledby={labelledBy}>
      <canvas ref={canvas} className="stage-canvas" aria-hidden="true" />
      {children}
    </section>
  );
}

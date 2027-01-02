"use client";

import type { ReactNode } from "react";
import { createPortal } from "react-dom";

/**
 * The dark layer a dialog sits on. Rendered at the end of the page: inside the main column,
 * which is a size container, some browsers would fit it to the column instead of the window.
 */
export function Overlay({ children }: { children: ReactNode }) {
  return createPortal(<div className="dialog-backdrop">{children}</div>, document.body);
}

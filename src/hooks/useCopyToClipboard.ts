import { useCallback, useEffect, useRef, useState } from 'react';

/**
 * Clipboard write helper with transient "copied" feedback and automatic
 * reset. Deduplicates the copy-button logic previously repeated across
 * LogViewer, PayloadInspector, AiAnalystDrawer and JwtAuthModal.
 */
export function useCopyToClipboard(resetMs = 2000) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  const copy = useCallback(
    (text: string) => {
      if (navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(text).catch(() => {});
      }
      setCopied(true);
      if (timerRef.current) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopied(false), resetMs);
    },
    [resetMs]
  );

  useEffect(
    () => () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    },
    []
  );

  return { copied, copy };
}

import {useCallback, useState} from "react";

// Notices the user closed, by a key that names what they were about (an
// evaluation id), so a closed notice stays closed and a new one still shows.
const KEY = "kubeseek.dismissed";
const KEEP = 50;

function load(): string[] {
  try {
    const v: unknown = JSON.parse(window.localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** The list with key added last; only the newest KEEP keys are kept. */
export function addDismissed(list: readonly string[], key: string): string[] {
  return [...list.filter(k => k !== key), key].slice(-KEEP);
}

export function useDismissed(): [(key: string) => boolean, (key: string) => void] {
  const [list, setList] = useState<string[]>(load);
  const dismiss = useCallback((key: string) => {
    setList(prev => {
      const next = addDismissed(prev, key);
      try {
        window.localStorage.setItem(KEY, JSON.stringify(next));
      } catch {
        // closed for this page only
      }
      return next;
    });
  }, []);
  const isDismissed = useCallback((key: string) => list.includes(key), [list]);
  return [isDismissed, dismiss];
}

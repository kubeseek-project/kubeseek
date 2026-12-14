import {useCallback, useSyncExternalStore} from "react";
import {isPeriod, type Period} from "./period.ts";

/**
 * Display defaults the user picks on the settings screen, kept in this browser only. They change what the
 * dashboard shows and counts first, never a result: the engine's results and the server's records stay as
 * they are.
 * - infra: whether the checks failing on node infrastructure only are shown (and counted) by default;
 *   a screen's own toggle still overrides it for that view.
 * - checksUnit: the unit the posture summary counts in first.
 * - exportInfra: whether the posture checks exports keep the node infrastructure objects.
 * - period: how far back the trend and the evaluation history look, as last picked.
 */
export type Prefs = {infra: "hide" | "show"; checksUnit: "check" | "object"; exportInfra: boolean; period: Period};

export const DEFAULT_PREFS: Prefs = {infra: "hide", checksUnit: "check", exportInfra: true, period: "all"};
const KEY = "kubeseek.prefs";

/** The saved defaults, each unknown or missing value replaced by its default. */
export function parsePrefs(raw: string | null): Prefs {
  try {
    const v: unknown = JSON.parse(raw ?? "{}");
    const o = v && typeof v === "object" ? (v as Record<string, unknown>) : {};
    return {
      infra: o.infra === "show" ? "show" : "hide",
      checksUnit: o.checksUnit === "object" ? "object" : "check",
      exportInfra: o.exportInfra !== false,
      period: isPeriod(o.period) ? o.period : DEFAULT_PREFS.period,
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

let cached: {raw: string | null; prefs: Prefs} | undefined;
const listeners = new Set<() => void>();

function read(): Prefs {
  let raw: string | null = null;
  try {
    raw = window.localStorage.getItem(KEY);
  } catch {
    // no storage: the defaults
  }
  if (!cached || cached.raw !== raw) cached = {raw, prefs: parsePrefs(raw)};
  return cached.prefs;
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  // another tab changing them
  const storage = (e: StorageEvent) => { if (e.key === KEY) listener(); };
  window.addEventListener("storage", storage);
  return () => { listeners.delete(listener); window.removeEventListener("storage", storage); };
}

export function usePrefs(): [Prefs, (change: Partial<Prefs>) => void] {
  const prefs = useSyncExternalStore(subscribe, read, () => DEFAULT_PREFS);
  const set = useCallback((change: Partial<Prefs>) => {
    const next = {...read(), ...change};
    try {
      window.localStorage.setItem(KEY, JSON.stringify(next));
    } catch {
      // no storage: the choice is not kept
    }
    listeners.forEach(l => l());
  }, []);
  return [prefs, set];
}

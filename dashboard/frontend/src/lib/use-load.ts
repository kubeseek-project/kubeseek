import {useCallback, useEffect, useRef, useState, type DependencyList} from "react";

const REFRESH = "kubeseek:refresh";

/** Reloads every useLoad on the page. */
export function refreshAll() {
  window.dispatchEvent(new Event(REFRESH));
}

export type Load<T> = {data: T | undefined; error: Error | undefined; loading: boolean; reload: () => void};

/**
 * Loads once per change of deps and, with every (ms), again on that
 * interval. The last data stays while a reload runs; a reload that fails
 * keeps it and sets error. Pass every = 0 to stop polling.
 */
export function useLoad<T>(load: (signal: AbortSignal) => Promise<T>, deps: DependencyList, every = 0): Load<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<Error>();
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;
  const reload = useCallback(() => setTick(t => t + 1), []);

  // New deps: forget the data of the old ones.
  useEffect(() => {
    setData(undefined);
    setError(undefined);
    setLoading(true);
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const controller = new AbortController();
    loadRef.current(controller.signal).then(
      value => { if (!controller.signal.aborted) { setData(value); setError(undefined); setLoading(false); } },
      reason => { if (!controller.signal.aborted) { setError(reason instanceof Error ? reason : new Error(String(reason))); setLoading(false); } },
    );
    return () => controller.abort();
  }, [...deps, tick]); // eslint-disable-line react-hooks/exhaustive-deps

  // The top bar's refresh button reloads whatever the screen shows.
  useEffect(() => {
    window.addEventListener(REFRESH, reload);
    return () => window.removeEventListener(REFRESH, reload);
  }, [reload]);

  useEffect(() => {
    if (!every) return;
    const timer = setInterval(() => { if (document.visibilityState === "visible") reload(); }, every);
    return () => clearInterval(timer);
  }, [every, reload]);

  return {data, error, loading, reload};
}

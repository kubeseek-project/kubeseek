import {useCallback, useEffect, useState} from "react";

// Dark by default, light on request; kept under the same key as the
// dashboard before the rewrite so a saved choice carries over.
export type Theme = "dark" | "light";
const KEY = "kubeseek.theme";

export function savedTheme(): Theme {
  try {
    return window.localStorage.getItem(KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
}

export function useTheme(): [Theme, (theme: Theme) => void] {
  const [theme, set] = useState<Theme>(savedTheme);
  useEffect(() => applyTheme(theme), [theme]);
  const choose = useCallback((next: Theme) => {
    set(next);
    try {
      window.localStorage.setItem(KEY, next);
    } catch {
      // the choice lasts for this page only
    }
  }, []);
  return [theme, choose];
}

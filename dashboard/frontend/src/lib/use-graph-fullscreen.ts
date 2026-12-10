import {useEffect, useState, type RefObject} from "react";

/** Browser fullscreen for the graph, or an expanded panel where that is refused. */
export function useGraphFullscreen(target: RefObject<HTMLElement | null>) {
  const [native, setNative] = useState(false);
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    const update = () => setNative(document.fullscreenElement === target.current);
    document.addEventListener("fullscreenchange", update);
    return () => document.removeEventListener("fullscreenchange", update);
  }, [target]);
  useEffect(() => {
    if (!expanded) return;
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !(event.target as HTMLElement | null)?.closest?.('[role="menu"],[role="listbox"]')) {
        event.preventDefault();
        event.stopPropagation();
        setExpanded(false);
      }
    };
    document.addEventListener("keydown", escape, true);
    return () => document.removeEventListener("keydown", escape, true);
  }, [expanded]);
  async function toggle() {
    if (native) {
      await document.exitFullscreen();
      return;
    }
    if (expanded) {
      setExpanded(false);
      return;
    }
    if (!target.current) return;
    try {
      await target.current.requestFullscreen();
    } catch {
      setExpanded(true);
    }
  }
  return {fullscreen: native || expanded, toggle};
}

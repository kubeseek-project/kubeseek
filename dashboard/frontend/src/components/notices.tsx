import {useEffect, useId, useReducer, useState, type ReactNode} from "react";
import {createPortal} from "react-dom";
import {Info, X} from "lucide-react";

/** Status notices float over the page's corner instead of pushing the page down. */
export function Notices({children}: {children: ReactNode}) {
  return <section className="ks-notices" aria-label="상태 알림">{children}</section>;
}

/** One notice; alert for one that reports a failure, onClose puts an X on it. */
export function Notice({children, onClose, alert = false, tone = "warn"}: {children: ReactNode; onClose?: () => void; alert?: boolean; tone?: "warn" | "info" | "run"}) {
  return (
    <div className={`ks-notice ${tone}`} role={alert ? "alert" : undefined}>
      <div className="ks-notice-body">{children}</div>
      {onClose && (
        <button type="button" className="ks-notice-close" aria-label="알림 닫기" title="닫기" onClick={onClose}>
          <X size={15} />
        </button>
      )}
    </div>
  );
}

/** Which mounted ErrorNotice shows each text: the same failure read by several parts of a screen floats once. */
const owners = new Map<string, string>();
const listeners = new Set<() => void>();
const emit = () => listeners.forEach(f => f());

/** A failed read, floated in the notice corner instead of pushing the page down; closable, back when the text changes. */
export function ErrorNotice({text, icon}: {text: string; icon?: ReactNode}) {
  const id = useId();
  const [, redraw] = useReducer((n: number) => n + 1, 0);
  const [closed, setClosed] = useState(false);
  useEffect(() => {
    const claim = () => { if (!owners.has(text)) { owners.set(text, id); emit(); } redraw(); };
    listeners.add(claim);
    claim();
    return () => {
      listeners.delete(claim);
      if (owners.get(text) === id) { owners.delete(text); emit(); }
    };
  }, [text, id]);
  useEffect(() => setClosed(false), [text]);
  if (closed || owners.get(text) !== id) return null;
  return <PageNotice alert onClose={() => setClosed(true)}>{icon ?? <Info size={16} />}<span>{text}</span></PageNotice>;
}

/** A notice a screen raises, shown in the app's notice corner with the status notices. */
export function PageNotice(props: Parameters<typeof Notice>[0]) {
  const [corner, setCorner] = useState<Element | null>(null);
  useEffect(() => setCorner(document.querySelector(".ks-notices")), []);
  return corner ? createPortal(<Notice {...props} />, corner) : null;
}

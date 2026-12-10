import {FAMILIES, FAMILY_LABEL, familyTint, kindFamily} from "@/lib/kind-color";

/** Colour key for the asset kinds on screen: only the families that are shown. */
export function KindLegend({kinds}: {kinds: string[]}) {
  const present = new Set(kinds.map(kindFamily));
  const shown = FAMILIES.filter(f => present.has(f));
  if (!shown.length) return null;
  return (
    <ul className="kind-legend" aria-label="자산 종류 색">
      {shown.map(f => <li key={f}><i style={{background: familyTint(f)}} aria-hidden="true" />{FAMILY_LABEL[f]}</li>)}
    </ul>
  );
}

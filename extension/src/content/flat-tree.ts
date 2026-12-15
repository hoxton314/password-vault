// Flat-tree helpers shared by the visibility check and the in-page guard.

/** The parent in the flat tree: parentElement, or the host of a shadow root. */
export function parentOf(e: Element): Element | null {
  if (e.parentElement) return e.parentElement;
  const r = e.getRootNode();
  return r instanceof ShadowRoot ? r.host : null;
}

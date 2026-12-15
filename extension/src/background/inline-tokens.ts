// One-time tokens that bind an inline suggestion iframe to the frame that asked for it (DC-7). The
// content script asks for a token (`content.inlineOpen`); the service worker records the browser-set
// context of that frame; the iframe redeems the token over its port. The iframe never learns the
// context from the page or the URL: it gets it from the service worker after redeeming. Pure.

export interface FrameContext {
  readonly tabId: number;
  readonly frameId: number;
  readonly documentId: string;
  /** The frame URL from `sender.url`. */
  readonly url: string;
  readonly topUrl: string | undefined;
  /** F2 pick mode: the iframe opens on the teach view for this item (form-fill.md §10.5). */
  readonly teach?: { readonly vaultId: string; readonly itemId: string };
  /** F3: opened by the popup's identity "Fill": the preview starts on this identity (§11.6). */
  readonly identity?: { readonly vaultId: string; readonly itemId: string };
  /** F4: opened by the popup's card "Fill" (top frame): the preview starts on this card (§12.3). */
  readonly card?: { readonly vaultId: string; readonly itemId: string };
}

interface Entry {
  readonly ctx: FrameContext;
  readonly expires: number;
}

export const TOKEN_TTL_MS = 30_000;
const MAX_OPEN = 64;

export class InlineTokens {
  private readonly open = new Map<string, Entry>();

  constructor(
    private readonly random: () => string,
    private readonly now: () => number,
  ) {}

  issue(ctx: FrameContext): string {
    this.sweep();
    const token = this.random();
    this.open.set(token, { ctx, expires: this.now() + TOKEN_TTL_MS });
    while (this.open.size > MAX_OPEN) {
      const first = this.open.keys().next();
      if (first.done) break;
      this.open.delete(first.value);
    }
    return token;
  }

  /**
   * Redeems a token once. The redeeming iframe must be in the same tab as the frame the token was
   * issued for (its own frame/document ids differ: it is a child frame).
   */
  redeem(token: string, iframeTabId: number): FrameContext | null {
    const e = this.open.get(token);
    this.open.delete(token);
    if (!e || e.expires < this.now() || e.ctx.tabId !== iframeTabId) return null;
    return e.ctx;
  }

  private sweep(): void {
    const t = this.now();
    for (const [k, e] of this.open) if (e.expires < t) this.open.delete(k);
  }
}

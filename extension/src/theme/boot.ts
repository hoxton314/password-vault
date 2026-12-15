// theme.js: loaded by every extension page as a classic script in <head> (static/*.html), so each one,
// including the in-page iframes (inline, notify, passkey bubble), is drawn in the account's theme
// without its own code knowing about it. See page.ts.

import { applyMirroredTheme, followTheme } from "./page.js";

// A classic script in <head> (static/*.html): this runs before the body is parsed or painted.
applyMirroredTheme();
followTheme();

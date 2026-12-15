// Pages (popup, setup) → service worker requests.

import * as platform from "../platform/index.js";
import { type PageRequest, type Reply, err, parseReply } from "./messages.js";

export async function request(req: PageRequest): Promise<Reply> {
  try {
    return parseReply(await platform.sendMessage(req)) ?? err("no_reply");
  } catch {
    return err("no_reply");
  }
}

import './globalAlias';
// The standalone build readable-stream's `browser` field selects; bundlers that ignore the field
// would otherwise resolve `main`, which requires Node's `stream`.
import { Stream as BrowserStream } from 'readable-stream/lib/ours/browser.js';
import type { Stream as StreamType } from 'readable-stream';

export const Stream: typeof StreamType = BrowserStream;

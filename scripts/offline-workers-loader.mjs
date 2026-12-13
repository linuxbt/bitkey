import { registerHooks } from 'node:module';

// Vite injects this build constant into modules shared with Web draft helpers.
globalThis.__NODEWARDEN_DEMO__ = false;

// Node lacks the Workers known-length stream; model its byte checks for unit tests.
globalThis.FixedLengthStream = class extends TransformStream {
  constructor(expected) {
    let size = 0;
    super({
      transform(chunk, controller) {
        size += chunk.byteLength;
        if (size > expected) throw new Error('FixedLengthStream received too many bytes');
        controller.enqueue(chunk);
      },
      flush() {
        if (size !== expected) throw new Error('FixedLengthStream received too few bytes');
      },
    });
  }
};

// Tests exercise routes and storage without running Cloudflare Durable Objects.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:workers') {
      const source = 'export class DurableObject {} export function waitUntil(p) { p.catch(() => {}); }';
      return { url: 'data:text/javascript,' + encodeURIComponent(source), shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

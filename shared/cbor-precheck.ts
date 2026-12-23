// deep840: structural pre-check before handing bytes to a CBOR
// decoder. A hostile payload of nested one-element arrays
// (0x81 0x81 0x81 ...) otherwise recurses the decoder to stack
// exhaustion, and a declared string/array length far beyond the
// input makes it allocate on faith. This walks the CBOR item
// structure iteratively with depth/item caps and verifies every
// declared length fits the remaining input. It does not build
// values; the real decoder still runs afterwards.

export interface CborPrecheckLimits {
  maxBytes?: number;
  maxDepth?: number;
  maxItems?: number;
}

export function assertCborStructure(bytes: Uint8Array, limits: CborPrecheckLimits = {}): void {
  const maxBytes = limits.maxBytes ?? 16 * 1024 * 1024;
  const maxDepth = limits.maxDepth ?? 32;
  const maxItems = limits.maxItems ?? 100_000;
  if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > maxBytes) {
    throw new Error('CBOR payload size out of range');
  }
  let offset = 0;
  let items = 0;
  // Stack of remaining child counts per open container. Indefinite
  // containers use Infinity and close on the break byte.
  const stack: number[] = [];

  const readArgument = (additional: number): number => {
    if (additional < 24) return additional;
    if (additional === 24) {
      if (offset + 1 > bytes.length) throw new Error('Truncated CBOR');
      return bytes[offset++];
    }
    if (additional === 25 || additional === 26 || additional === 27) {
      const width = additional === 25 ? 2 : additional === 26 ? 4 : 8;
      if (offset + width > bytes.length) throw new Error('Truncated CBOR');
      let value = 0;
      for (let i = 0; i < width; i += 1) {
        value = value * 256 + bytes[offset++];
        if (value > Number.MAX_SAFE_INTEGER) throw new Error('CBOR length out of range');
      }
      return value;
    }
    if (additional === 31) return -1; // indefinite
    throw new Error('Invalid CBOR additional information');
  };

  const completeItem = (): void => {
    // One item finished at the current level; cascade-close any
    // containers whose child count is exhausted.
    while (stack.length) {
      const top = stack.length - 1;
      if (stack[top] === Infinity) return;
      stack[top] -= 1;
      if (stack[top] > 0) return;
      stack.pop();
    }
  };

  let rootDone = false;
  while (offset < bytes.length) {
    if (rootDone) throw new Error('Trailing bytes after CBOR item');
    if (++items > maxItems) throw new Error('CBOR item count out of range');
    const initial = bytes[offset++];
    const major = initial >> 5;
    const additional = initial & 0x1f;
    if (initial === 0xff) {
      // Break: only valid closing an indefinite container.
      if (!stack.length || stack[stack.length - 1] !== Infinity) {
        throw new Error('Unexpected CBOR break');
      }
      stack.pop();
      if (!stack.length) rootDone = true;
      else {
        completeItem();
        // itemfix2: an indefinite container/string can be the final
        // leaf that closes every definite parent; without this the
        // root was never marked done and valid sealed items were
        // rejected as truncated (rendered nameless/empty).
        if (!stack.length) rootDone = true;
      }
      continue;
    }
    if (major === 7) {
      // Simple values / floats: argument width depends on additional.
      if (additional === 24) offset += 1;
      else if (additional === 25) offset += 2;
      else if (additional === 26) offset += 4;
      else if (additional === 27) offset += 8;
      else if (additional >= 28) throw new Error('Invalid CBOR simple value');
      if (offset > bytes.length) throw new Error('Truncated CBOR');
      if (!stack.length) rootDone = true;
      else {
        completeItem();
        // itemfix: a simple value/float can be the final leaf that
        // closes every container; without this the root was never
        // marked done and valid payloads ending in null/bool/float
        // were rejected as truncated.
        if (!stack.length) rootDone = true;
      }
      continue;
    }
    const argument = readArgument(additional);
    switch (major) {
      case 0:
      case 1:
        if (argument < 0) throw new Error('Invalid CBOR integer');
        if (!stack.length) rootDone = true;
        else completeItem();
        break;
      case 2:
      case 3: {
        if (argument === -1) {
          // Indefinite string: chunks are definite strings of the
          // same major type, closed by break. Model as a container.
          if (stack.length >= maxDepth) throw new Error('CBOR nesting too deep');
          stack.push(Infinity);
        } else {
          if (offset + argument > bytes.length) throw new Error('CBOR string length out of range');
          offset += argument;
          if (!stack.length) rootDone = true;
          else completeItem();
        }
        break;
      }
      case 4:
      case 5: {
        const children = argument === -1 ? Infinity : major === 5 ? argument * 2 : argument;
        if (children === 0) {
          if (!stack.length) rootDone = true;
          else completeItem();
        } else {
          if (stack.length >= maxDepth) throw new Error('CBOR nesting too deep');
          stack.push(children);
        }
        break;
      }
      case 6:
        if (argument < 0) throw new Error('Invalid CBOR tag');
        // Tag wraps exactly one following item; depth counts it.
        if (stack.length >= maxDepth) throw new Error('CBOR nesting too deep');
        stack.push(1);
        break;
      default:
        throw new Error('Invalid CBOR major type');
    }
    if (stack.length === 0 && offset >= bytes.length) rootDone = true;
    else if (stack.length === 0) rootDone = true;
  }
  if (stack.length) throw new Error('Truncated CBOR container');
  if (!rootDone) throw new Error('Truncated CBOR');
}

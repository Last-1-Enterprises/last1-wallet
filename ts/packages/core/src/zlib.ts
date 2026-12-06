import { WalletError } from "./errors.js";

/** Output cap for a status-list decompression. One mebibyte. Exact size is accepted. Another output byte, or a full buffer with input still remaining, is not. */
export const MAX_INFLATED_BYTES = 1_048_576;

export async function deflateZlib(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new CompressionStream("deflate");
  return collect(stream, bytes, MAX_INFLATED_BYTES);
}

export async function inflateZlib(bytes: Uint8Array, maxBytes = MAX_INFLATED_BYTES): Promise<Uint8Array> {
  const stream = new DecompressionStream("deflate");
  return collect(stream, bytes, maxBytes);
}

async function collect(
  stream: CompressionStream | DecompressionStream,
  bytes: Uint8Array,
  maxBytes: number,
): Promise<Uint8Array> {
  const reader = stream.readable.getReader();
  const writer = stream.writable.getWriter();
  const written = (async () => {
    await writer.write(bytes as BufferSource);
    await writer.close();
  })();
  written.catch(() => undefined);
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new WalletError("malformed", "decompressed status list exceeds the size cap");
      }
      chunks.push(value);
    }
    await written;
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    if (error instanceof WalletError) throw error;
    throw new WalletError("malformed", "status list is not valid zlib data");
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

const LENGTH_PREFIX_BYTES = 4;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Serializes `obj` to JSON, prefixes it with its length, then writes it to
 * `socket` as a sequence of small chunks with a delay between each —
 * an imitation of a packet-size-limited, slow (radio) link. The receiving
 * side only ever sees a plain byte stream (via FrameReader), so this
 * fragmentation is transparent to the message-level protocol, exactly like
 * a real link layer.
 */
async function sendMessage(socket, obj, { chunkSize = 32, chunkDelayMs = 25, onFragment } = {}) {
  const payload = Buffer.from(JSON.stringify(obj), "utf-8");
  const header = Buffer.alloc(LENGTH_PREFIX_BYTES);
  header.writeUInt32BE(payload.length, 0);
  const frame = Buffer.concat([header, payload]);

  const totalChunks = Math.ceil(frame.length / chunkSize);
  for (let i = 0; i < totalChunks; i++) {
    const chunk = frame.subarray(i * chunkSize, (i + 1) * chunkSize);
    socket.write(chunk);
    if (onFragment) {
      onFragment({ index: i + 1, total: totalChunks, bytes: chunk.length });
    }
    if (i < totalChunks - 1) {
      await sleep(chunkDelayMs);
    }
  }
}

/**
 * Reassembles length-prefixed JSON messages out of a raw byte stream that
 * may arrive in arbitrarily small fragments (see sendMessage above).
 */
function createFrameReader(onMessage) {
  let buffer = Buffer.alloc(0);

  return function feed(chunk) {
    buffer = Buffer.concat([buffer, chunk]);

    while (true) {
      if (buffer.length < LENGTH_PREFIX_BYTES) return;
      const payloadLength = buffer.readUInt32BE(0);
      const frameLength = LENGTH_PREFIX_BYTES + payloadLength;
      if (buffer.length < frameLength) return;

      const payload = buffer.subarray(LENGTH_PREFIX_BYTES, frameLength);
      buffer = buffer.subarray(frameLength);

      const obj = JSON.parse(payload.toString("utf-8"));
      onMessage(obj);
    }
  };
}

module.exports = { sendMessage, createFrameReader };

const { sendMessage, createFrameReader } = require("./framing");

/**
 * A minimal transport-agnostic message channel: { send(obj) -> Promise, onMessage(cb) -> unsubscribe }.
 * handshake.js only ever talks to objects shaped like this, so the exact same
 * handshake code works over a direct socket (base variant) or over a routed,
 * multi-hop virtual channel (topology variant).
 */
class Channel {
  constructor({ send, onMessage }) {
    this._send = send;
    this._onMessage = onMessage;
  }

  send(obj) {
    return this._send(obj);
  }

  onMessage(cb) {
    return this._onMessage(cb);
  }
}

function channelFromSocket(socket, framingOpts = {}) {
  const listeners = [];
  const feed = createFrameReader((obj) => {
    for (const cb of listeners.slice()) cb(obj);
  });
  socket.on("data", feed);

  // A single TCP socket can only carry one fragmented message at a time —
  // two concurrent sendMessage() calls would interleave their chunks on the
  // wire and corrupt both frames. All sends on this channel are therefore
  // serialized through one queue (relays routinely fire sends back-to-back
  // for traffic arriving on different hops of the topology).
  let sendQueue = Promise.resolve();
  function queuedSend(obj) {
    const result = sendQueue.then(() => sendMessage(socket, obj, framingOpts));
    sendQueue = result.catch(() => {});
    return result;
  }

  return new Channel({
    send: queuedSend,
    onMessage: (cb) => {
      listeners.push(cb);
      return () => {
        const i = listeners.indexOf(cb);
        if (i !== -1) listeners.splice(i, 1);
      };
    },
  });
}

module.exports = { Channel, channelFromSocket };

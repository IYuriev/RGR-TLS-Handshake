const { sendMessage, createFrameReader } = require("./framing");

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

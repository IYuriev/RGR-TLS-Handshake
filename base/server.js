const net = require("net");
const cryptoUtils = require("../src/crypto-utils");
const { channelFromSocket } = require("../src/channel");
const { performServerSide } = require("../src/handshake");

const PORT = 4443;

const keyPair = cryptoUtils.generateKeyPair();
const { certPem } = cryptoUtils.createSelfSignedCertificate(keyPair, "rgr-base-server");

console.log("[server] згенеровано RSA-2048 ключову пару і self-signed X.509-сертифікат (CN=rgr-base-server)");

const server = net.createServer((socket) => {
  const remote = `${socket.remoteAddress}:${socket.remotePort}`;
  console.log(`[server] з'єднання від ${remote}`);

  const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });

  (async () => {
    try {
      const { sessionKey } = await performServerSide(channel, {
        keyPair,
        certPem,
        log: (msg) => console.log(`[server] ${msg}`),
      });

      channel.onMessage((msg) => {
        if (msg.type !== "APP_DATA") return;
        const plaintext = cryptoUtils.aesDecrypt(sessionKey, msg).toString("utf-8");
        console.log(`[server] [захищені дані від клієнта]\n${plaintext}`);
      });
    } catch (e) {
      console.log(`[server] рукостискання провалено: ${e.message}`);
      socket.destroy();
    }
  })();

  socket.on("close", () => console.log(`[server] з'єднання з ${remote} закрито`));
  socket.on("error", (e) => console.log(`[server] помилка сокета: ${e.message}`));
});

server.listen(PORT, () => {
  console.log(`[server] слухає порт ${PORT}`);
});

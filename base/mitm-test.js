const net = require("net");
const { channelFromSocket } = require("../src/channel");
const { performClientSide } = require("../src/handshake");

const REAL_SERVER_PORT = 4443;
const PROXY_PORT = 4444;

const proxyServer = net.createServer((clientSocket) => {
  const serverSocket = net.createConnection(REAL_SERVER_PORT, "127.0.0.1", () => {
    const toClient = channelFromSocket(clientSocket, { chunkSize: 65536, chunkDelayMs: 0 });
    const toServer = channelFromSocket(serverSocket, { chunkSize: 65536, chunkDelayMs: 0 });

    toClient.onMessage((msg) => {
      if (msg.type === "CLIENT_HELLO") {
        const tampered = { ...msg, message: msg.message + "-TAMPERED-BY-MITM" };
        console.log(`[proxy] перехопив CLIENT_HELLO, підмінив message: "${msg.message}" -> "${tampered.message}"`);
        toServer.send(tampered);
        return;
      }
      toServer.send(msg);
    });

    toServer.onMessage((msg) => toClient.send(msg));

    serverSocket.on("close", () => clientSocket.destroy());
    clientSocket.on("close", () => serverSocket.destroy());
    serverSocket.on("error", () => clientSocket.destroy());
  });
  serverSocket.on("error", (e) => console.log("[proxy] помилка з'єднання зі справжнім сервером:", e.message));
});

proxyServer.listen(PROXY_PORT, async () => {
  console.log(`[proxy] МITM-проксі слухає порт ${PROXY_PORT}, пересилає на справжній сервер ${REAL_SERVER_PORT}`);

  let settled = false;
  const finish = (ok, message) => {
    if (settled) return;
    settled = true;
    console.log(ok ? "\n[РЕЗУЛЬТАТ] Рукостискання ПРОЙШЛО — підміну не виявлено (це була б вразливість)." : `\n[РЕЗУЛЬТАТ] ${message}`);
    socket.destroy();
    proxyServer.close();
    process.exit(0);
  };

  const socket = net.createConnection(PROXY_PORT, "127.0.0.1", async () => {
    const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });
    try {
      await performClientSide(channel, { log: (m) => console.log(`[client-через-проксі] ${m}`) });
      finish(true);
    } catch (e) {
      finish(false, `Рукостискання ПРОВАЛЕНО: ${e.message}\n[РЕЗУЛЬТАТ] Підміну message в CLIENT_HELLO виявлено завдяки transcript-hash — саме так і мало статись.`);
    }
  });
  socket.on("error", (e) => console.log("[client-через-проксі] помилка з'єднання:", e.message));
  socket.on("close", () => finish(false, "З'єднання закрито сервером без SERVER_READY — підміну виявлено і рукостискання коректно провалено."));
});

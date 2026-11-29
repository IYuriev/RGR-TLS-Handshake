const net = require("net");
const fs = require("fs");
const readline = require("readline");
const cryptoUtils = require("../src/crypto-utils");
const { channelFromSocket } = require("../src/channel");
const { performClientSide } = require("../src/handshake");

const PORT = 4443;
const HOST = "127.0.0.1";

const socket = net.createConnection(PORT, HOST, async () => {
  console.log(`[client] з'єднано з сервером ${HOST}:${PORT}`);

  const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });

  try {
    const { sessionKey } = await performClientSide(channel, {
      log: (msg) => console.log(`[client] ${msg}`),
    });

    console.log(
      "[client] Канал захищено. Введи текст для чату (або 'file:<шлях>', щоб надіслати вміст файлу), Ctrl+D — вихід."
    );

    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.on("line", async (line) => {
      let text = line;
      if (line.startsWith("file:")) {
        const filePath = line.slice(5).trim();
        text = fs.readFileSync(filePath, "utf-8");
        console.log(`[client] прочитано файл ${filePath} (${text.length} символів), надсилаю зашифрованим...`);
      }
      const payload = cryptoUtils.aesEncrypt(sessionKey, Buffer.from(text, "utf-8"));
      await channel.send({ type: "APP_DATA", ...payload });
      console.log("[client] надіслано (AES-256-GCM, сесійний ключ)");
    });
    rl.on("close", () => {
      console.log("[client] завершення.");
      socket.end();
      process.exit(0);
    });
  } catch (e) {
    console.log(`[client] рукостискання провалено: ${e.message}`);
    socket.destroy();
  }
});

socket.on("error", (e) => console.log(`[client] помилка з'єднання: ${e.message}`));

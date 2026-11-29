// Контрольна перевірка: надсилає CLIENT_KEY_EXCHANGE з premaster secret,
// навмисно зашифрованим публічним ключем ЧУЖОЇ пари (не сервера), щоб
// довести, що сервер коректно відхиляє підроблений handshake.
// Запускати, коли base/server.js уже працює: node base/tamper-test.js

const net = require("net");
const crypto = require("crypto");
const { channelFromSocket } = require("../src/channel");
const { waitForNextMessage } = require("../src/handshake");
const cryptoUtils = require("../src/crypto-utils");

const PORT = 4443;
const HOST = "127.0.0.1";

const socket = net.createConnection(PORT, HOST, async () => {
  const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });

  const clientRandom = crypto.randomBytes(32).toString("hex");
  await channel.send({ type: "CLIENT_HELLO", random: clientRandom, message: "tamper-test" });
  console.log("[tamper-test] надіслано CLIENT_HELLO");

  await waitForNextMessage(channel);
  console.log("[tamper-test] отримано SERVER_HELLO із сертифікатом");

  const wrongKeyPair = cryptoUtils.generateKeyPair();
  const premaster = crypto.randomBytes(48);
  const badEncrypted = cryptoUtils.rsaEncrypt(wrongKeyPair.publicKey, premaster);
  await channel.send({ type: "CLIENT_KEY_EXCHANGE", encryptedPremaster: badEncrypted.toString("base64") });
  console.log("[tamper-test] надіслано premaster, зашифрований ЧУЖИМ публічним ключем (навмисно невірний)");
  console.log("[tamper-test] дивись лог сервера — рукостискання має провалитись");

  setTimeout(() => {
    socket.end();
    process.exit(0);
  }, 1000);
});

socket.on("error", (e) => console.log("[tamper-test] помилка:", e.message));

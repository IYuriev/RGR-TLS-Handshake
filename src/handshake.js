const crypto = require("crypto");
const cryptoUtils = require("./crypto-utils");

function waitForNextMessage(channel) {
  return new Promise((resolve) => {
    const unsubscribe = channel.onMessage((msg) => {
      unsubscribe();
      resolve(msg);
    });
  });
}

/**
 * Server side of the handshake (steps 2, 4, 5, 6 from the assignment).
 * `channel` is any object shaped like src/channel.js's Channel.
 */
async function performServerSide(channel, { keyPair, certPem, log = () => {} }) {
  const clientHello = await waitForNextMessage(channel);
  log(`Отримано CLIENT_HELLO: random=${clientHello.random.slice(0, 16)}..., message="${clientHello.message}"`);

  const serverRandom = crypto.randomBytes(32).toString("hex");
  const serverMessage = `server-hello-${crypto.randomBytes(4).toString("hex")}`;
  await channel.send({
    type: "SERVER_HELLO",
    random: serverRandom,
    message: serverMessage,
    certificatePem: certPem,
  });
  log(`Надіслано SERVER_HELLO: random=${serverRandom.slice(0, 16)}..., сертифікат додано (${certPem.length} байт PEM)`);

  const keyExchange = await waitForNextMessage(channel);
  const encryptedPremaster = Buffer.from(keyExchange.encryptedPremaster, "base64");
  const premaster = cryptoUtils.rsaDecrypt(keyPair.privateKey, encryptedPremaster);
  log(`Отримано CLIENT_KEY_EXCHANGE і розшифровано premaster secret (${premaster.length} байт)`);

  const sessionKey = cryptoUtils.deriveSessionKey(
    premaster,
    Buffer.from(clientHello.random, "hex"),
    Buffer.from(serverRandom, "hex")
  );
  log("Сесійний ключ обчислено: HKDF-SHA256(premaster, clientRandom||serverRandom), 256 біт");

  const clientReady = await waitForNextMessage(channel);
  let clientReadyText;
  try {
    clientReadyText = cryptoUtils.aesDecrypt(sessionKey, clientReady).toString("utf-8");
  } catch (e) {
    log(`CLIENT_READY не розшифровано — рукостискання провалено (${e.message})`);
    throw new Error(`handshake-failed: ${e.message}`);
  }
  log(`CLIENT_READY розшифровано: "${clientReadyText}" — сесійні ключі збіглися`);

  const readyPayload = cryptoUtils.aesEncrypt(sessionKey, Buffer.from("ready"));
  await channel.send({ type: "SERVER_READY", ...readyPayload });
  log("Надіслано SERVER_READY (AES-256-GCM, сесійний ключ)");
  log("Рукостискання завершено — канал готовий до передачі даних");

  return { sessionKey };
}

/**
 * Client side of the handshake (steps 1, 3, 4, 5, 6 from the assignment).
 * `rootCertPem`, when provided, turns on real certificate-chain verification
 * (the extended variant); omit it to skip step 3, as the base variant allows.
 */
async function performClientSide(channel, { rootCertPem = null, log = () => {} }) {
  const clientRandom = crypto.randomBytes(32).toString("hex");
  const clientMessage = `client-hello-${crypto.randomBytes(4).toString("hex")}`;
  await channel.send({ type: "CLIENT_HELLO", random: clientRandom, message: clientMessage });
  log(`Надіслано CLIENT_HELLO: random=${clientRandom.slice(0, 16)}..., message="${clientMessage}"`);

  const serverHello = await waitForNextMessage(channel);
  log(
    `Отримано SERVER_HELLO: random=${serverHello.random.slice(0, 16)}..., сертифікат отримано (${serverHello.certificatePem.length} байт PEM)`
  );

  if (rootCertPem) {
    const verified = cryptoUtils.verifyCertificateChain(rootCertPem, serverHello.certificatePem);
    log(`Перевірка сертифіката проти root CA: ${verified ? "ПРОЙДЕНО" : "ПРОВАЛЕНО"}`);
    if (!verified) {
      throw new Error("handshake-failed: certificate chain verification failed");
    }
  } else {
    log("Автентифікація сертифіката пропущена (так дозволяє базовий варіант завдання)");
  }

  const serverPublicKey = cryptoUtils.publicKeyFromCertPem(serverHello.certificatePem);
  const premaster = crypto.randomBytes(48);
  const encryptedPremaster = cryptoUtils.rsaEncrypt(serverPublicKey, premaster);
  await channel.send({ type: "CLIENT_KEY_EXCHANGE", encryptedPremaster: encryptedPremaster.toString("base64") });
  log(`Надіслано CLIENT_KEY_EXCHANGE: premaster secret зашифровано публічним ключем сервера (RSA-OAEP, ${encryptedPremaster.length} байт)`);

  const sessionKey = cryptoUtils.deriveSessionKey(
    premaster,
    Buffer.from(clientRandom, "hex"),
    Buffer.from(serverHello.random, "hex")
  );
  log("Сесійний ключ обчислено: HKDF-SHA256(premaster, clientRandom||serverRandom), 256 біт");

  const readyPayload = cryptoUtils.aesEncrypt(sessionKey, Buffer.from("ready"));
  await channel.send({ type: "CLIENT_READY", ...readyPayload });
  log("Надіслано CLIENT_READY (AES-256-GCM, сесійний ключ)");

  const serverReady = await waitForNextMessage(channel);
  let serverReadyText;
  try {
    serverReadyText = cryptoUtils.aesDecrypt(sessionKey, serverReady).toString("utf-8");
  } catch (e) {
    log(`SERVER_READY не розшифровано — рукостискання провалено (${e.message})`);
    throw new Error(`handshake-failed: ${e.message}`);
  }
  log(`SERVER_READY розшифровано: "${serverReadyText}" — сесійні ключі збіглися`);
  log("Рукостискання завершено — канал готовий до передачі даних");

  return { sessionKey };
}

module.exports = { performServerSide, performClientSide, waitForNextMessage };

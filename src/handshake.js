const crypto = require("crypto");
const cryptoUtils = require("./crypto-utils");

function transcriptHash({ clientHello, serverHello, keyExchange }) {
  const canonical = [
    clientHello.random,
    clientHello.message,
    serverHello.random,
    serverHello.message,
    serverHello.certificatePem,
    keyExchange.encryptedPremaster,
  ].join("|");
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

function waitForNextMessage(channel) {
  return new Promise((resolve) => {
    const unsubscribe = channel.onMessage((msg) => {
      unsubscribe();
      resolve(msg);
    });
  });
}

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

  const myTranscriptHash = transcriptHash({
    clientHello,
    serverHello: { random: serverRandom, message: serverMessage, certificatePem: certPem },
    keyExchange,
  });

  const clientReady = await waitForNextMessage(channel);
  let clientReadyHash;
  try {
    clientReadyHash = cryptoUtils.aesDecrypt(sessionKey, clientReady).toString("utf-8");
  } catch (e) {
    log(`CLIENT_READY не розшифровано — рукостискання провалено (${e.message})`);
    throw new Error(`handshake-failed: ${e.message}`);
  }
  if (clientReadyHash !== myTranscriptHash) {
    log(
      `CLIENT_READY розшифровано, але хеш рукостискання НЕ збігається (очікував ${myTranscriptHash.slice(0, 12)}..., отримав ${clientReadyHash.slice(0, 12)}...) — щось підмінено дорогою`
    );
    throw new Error("handshake-failed: transcript hash mismatch");
  }
  log(`CLIENT_READY розшифровано, хеш рукостискання збігається (${clientReadyHash.slice(0, 12)}...) — ключі й транскрипт підтверджено`);

  const readyPayload = cryptoUtils.aesEncrypt(sessionKey, Buffer.from(myTranscriptHash));
  await channel.send({ type: "SERVER_READY", ...readyPayload });
  log("Надіслано SERVER_READY (AES-256-GCM, хеш рукостискання замість простого \"ready\")");
  log("Рукостискання завершено — канал готовий до передачі даних");

  return { sessionKey };
}

async function performClientSide(channel, { rootCertPem = null, expectedCommonName = null, log = () => {} }) {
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

    if (expectedCommonName) {
      const actualCommonName = cryptoUtils.getCommonName(serverHello.certificatePem);
      const nameMatches = actualCommonName === expectedCommonName;
      log(
        `Перевірка імені в сертифікаті: очікував "${expectedCommonName}", отримав "${actualCommonName}" — ${nameMatches ? "ЗБІГАЄТЬСЯ" : "НЕ ЗБІГАЄТЬСЯ"}`
      );
      if (!nameMatches) {
        throw new Error(
          `handshake-failed: certificate common name mismatch (expected "${expectedCommonName}", got "${actualCommonName}")`
        );
      }
    }
  } else {
    log("Автентифікація сертифіката пропущена (так дозволяє базовий варіант завдання)");
  }

  const serverPublicKey = cryptoUtils.publicKeyFromCertPem(serverHello.certificatePem);
  const premaster = crypto.randomBytes(48);
  const encryptedPremaster = cryptoUtils.rsaEncrypt(serverPublicKey, premaster);
  const keyExchange = { encryptedPremaster: encryptedPremaster.toString("base64") };
  await channel.send({ type: "CLIENT_KEY_EXCHANGE", ...keyExchange });
  log(`Надіслано CLIENT_KEY_EXCHANGE: premaster secret зашифровано публічним ключем сервера (RSA-OAEP, ${encryptedPremaster.length} байт)`);

  const sessionKey = cryptoUtils.deriveSessionKey(
    premaster,
    Buffer.from(clientRandom, "hex"),
    Buffer.from(serverHello.random, "hex")
  );
  log("Сесійний ключ обчислено: HKDF-SHA256(premaster, clientRandom||serverRandom), 256 біт");

  const myTranscriptHash = transcriptHash({
    clientHello: { random: clientRandom, message: clientMessage },
    serverHello,
    keyExchange,
  });

  const readyPayload = cryptoUtils.aesEncrypt(sessionKey, Buffer.from(myTranscriptHash));
  await channel.send({ type: "CLIENT_READY", ...readyPayload });
  log("Надіслано CLIENT_READY (AES-256-GCM, хеш рукостискання замість простого \"ready\")");

  const serverReady = await waitForNextMessage(channel);
  let serverReadyHash;
  try {
    serverReadyHash = cryptoUtils.aesDecrypt(sessionKey, serverReady).toString("utf-8");
  } catch (e) {
    log(`SERVER_READY не розшифровано — рукостискання провалено (${e.message})`);
    throw new Error(`handshake-failed: ${e.message}`);
  }
  if (serverReadyHash !== myTranscriptHash) {
    log(
      `SERVER_READY розшифровано, але хеш рукостискання НЕ збігається (очікував ${myTranscriptHash.slice(0, 12)}..., отримав ${serverReadyHash.slice(0, 12)}...) — щось підмінено дорогою`
    );
    throw new Error("handshake-failed: transcript hash mismatch");
  }
  log(`SERVER_READY розшифровано, хеш рукостискання збігається (${serverReadyHash.slice(0, 12)}...) — ключі й транскрипт підтверджено`);
  log("Рукостискання завершено — канал готовий до передачі даних");

  return { sessionKey };
}

module.exports = { performServerSide, performClientSide, waitForNextMessage };

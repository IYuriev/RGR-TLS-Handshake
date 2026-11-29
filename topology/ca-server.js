const net = require("net");
const cryptoUtils = require("../src/crypto-utils");
const { channelFromSocket } = require("../src/channel");
const { CA_PORT } = require("./topology-config");

const caKeyPair = cryptoUtils.generateKeyPair();
const { cert: caCert, certPem: rootCertPem } = cryptoUtils.createSelfSignedCertificate(caKeyPair, "rgr-root-ca");

console.log("[CA] згенеровано root RSA-2048 ключову пару і self-signed root-сертифікат (CN=rgr-root-ca)");
console.log(`[CA] root-сертифікат (${rootCertPem.length} байт PEM) готовий видаватись вузлам топології`);

let issuedCount = 0;
const issuedNames = new Set();

const server = net.createServer((socket) => {
  const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });

  channel.onMessage(async (msg) => {
    if (msg.type === "CSR") {
      const parsed = cryptoUtils.verifyCsr(msg.csrPem);
      if (!parsed) {
        console.log("[CA] відхилено CSR: недійсний підпис (не доведено володіння приватним ключем)");
        await channel.send({ type: "CSR_REJECTED", reason: "invalid CSR signature" });
        return;
      }

      if (issuedNames.has(parsed.commonName)) {
        console.log(`[CA] відхилено CSR для "${parsed.commonName}": це ім'я вже видане іншому ключу`);
        await channel.send({ type: "CSR_REJECTED", reason: `name "${parsed.commonName}" already issued` });
        return;
      }

      issuedCount += 1;
      issuedNames.add(parsed.commonName);
      const { certPem } = cryptoUtils.createCaSignedCertificate({
        subjectPublicKey: parsed.publicKey,
        subjectCommonName: parsed.commonName,
        caCert,
        caPrivateKey: caKeyPair.privateKey,
        serialNumber: String(issuedCount + 1).padStart(2, "0"),
      });
      console.log(`[CA] CSR підтверджено (підпис дійсний) і підписано сертифікат для вузла "${parsed.commonName}" (серійний №${issuedCount + 1})`);
      await channel.send({ type: "CERT_ISSUED", certPem, rootCertPem });
    } else if (msg.type === "VERIFY_REQUEST") {
      const ok = cryptoUtils.verifyCertificateChain(rootCertPem, msg.certPem);
      console.log(`[CA] запит на перевірку сертифіката від "${msg.nodeId || "?"}": ${ok ? "ВАЛІДНИЙ" : "НЕВАЛІДНИЙ"}`);
      await channel.send({ type: "VERIFY_RESULT", valid: ok });
    }
  });
});

server.listen(CA_PORT, () => {
  console.log(`[CA] сервер перевірки root-сертифіката слухає порт ${CA_PORT}`);
});

const net = require("net");
const cryptoUtils = require("../src/crypto-utils");
const { channelFromSocket } = require("../src/channel");
const { CA_PORT } = require("./topology-config");

const caKeyPair = cryptoUtils.generateKeyPair();
const { cert: caCert, certPem: rootCertPem } = cryptoUtils.createSelfSignedCertificate(caKeyPair, "rgr-root-ca");

console.log("[CA] згенеровано root RSA-2048 ключову пару і self-signed root-сертифікат (CN=rgr-root-ca)");
console.log(`[CA] root-сертифікат (${rootCertPem.length} байт PEM) готовий видаватись вузлам топології`);

let issuedCount = 0;

const server = net.createServer((socket) => {
  const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });

  channel.onMessage(async (msg) => {
    if (msg.type === "CSR") {
      const subjectPublicKey = cryptoUtils.publicKeyFromPem(msg.publicKeyPem);
      issuedCount += 1;
      const { certPem } = cryptoUtils.createCaSignedCertificate({
        subjectPublicKey,
        subjectCommonName: msg.nodeId,
        caCert,
        caPrivateKey: caKeyPair.privateKey,
        serialNumber: String(issuedCount + 1).padStart(2, "0"),
      });
      console.log(`[CA] підписано сертифікат для вузла "${msg.nodeId}" (серійний №${issuedCount + 1})`);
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

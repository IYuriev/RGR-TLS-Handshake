const crypto = require("crypto");
const forge = require("node-forge");

const RSA_KEY_BITS = 2048;

function generateKeyPair() {
  return forge.pki.rsa.generateKeyPair({ bits: RSA_KEY_BITS, e: 0x10001 });
}

function buildCertificate({ publicKey, subjectCommonName, issuerCommonName, serialNumber }) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = serialNumber || "01";
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 1);

  const subjectAttrs = [{ name: "commonName", value: subjectCommonName }];
  const issuerAttrs = [{ name: "commonName", value: issuerCommonName }];

  cert.setSubject(subjectAttrs);
  cert.setIssuer(issuerAttrs);

  cert.setExtensions([
    { name: "basicConstraints", cA: issuerCommonName === subjectCommonName },
    { name: "keyUsage", keyCertSign: true, digitalSignature: true, keyEncipherment: true },
  ]);

  return cert;
}

function createSelfSignedCertificate(keyPair, commonName) {
  const cert = buildCertificate({
    publicKey: keyPair.publicKey,
    subjectCommonName: commonName,
    issuerCommonName: commonName,
  });
  cert.sign(keyPair.privateKey, forge.md.sha256.create());
  return { cert, certPem: forge.pki.certificateToPem(cert) };
}

function createCaSignedCertificate({ subjectPublicKey, subjectCommonName, caCert, caPrivateKey, serialNumber }) {
  const cert = buildCertificate({
    publicKey: subjectPublicKey,
    subjectCommonName,
    issuerCommonName: caCert.subject.getField("CN").value,
    serialNumber,
  });
  cert.sign(caPrivateKey, forge.md.sha256.create());
  return { cert, certPem: forge.pki.certificateToPem(cert) };
}

function createCsr(keyPair, commonName) {
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keyPair.publicKey;
  csr.setSubject([{ name: "commonName", value: commonName }]);
  csr.sign(keyPair.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

function verifyCsr(csrPem) {
  try {
    const csr = forge.pki.certificationRequestFromPem(csrPem);
    if (!csr.verify()) return null;
    return { publicKey: csr.publicKey, commonName: csr.subject.getField("CN").value };
  } catch (e) {
    return null;
  }
}

function getCommonName(certPem) {
  return certFromPem(certPem).subject.getField("CN").value;
}

function publicKeyToPem(publicKey) {
  return forge.pki.publicKeyToPem(publicKey);
}

function publicKeyFromPem(pem) {
  return forge.pki.publicKeyFromPem(pem);
}

function certFromPem(pem) {
  return forge.pki.certificateFromPem(pem);
}

function publicKeyFromCertPem(pem) {
  return certFromPem(pem).publicKey;
}

function verifyCertificateChain(rootCertPem, certPem) {
  const rootCert = certFromPem(rootCertPem);
  const cert = certFromPem(certPem);
  const caStore = forge.pki.createCaStore([rootCert]);
  try {
    forge.pki.verifyCertificateChain(caStore, [cert]);
    return true;
  } catch (e) {
    return false;
  }
}

function rsaEncrypt(forgePublicKey, buffer) {
  const binary = buffer.toString("binary");
  const encrypted = forgePublicKey.encrypt(binary, "RSA-OAEP", {
    md: forge.md.sha256.create(),
    mgf1: { md: forge.md.sha256.create() },
  });
  return Buffer.from(encrypted, "binary");
}

function rsaDecrypt(forgePrivateKey, buffer) {
  const binary = buffer.toString("binary");
  const decrypted = forgePrivateKey.decrypt(binary, "RSA-OAEP", {
    md: forge.md.sha256.create(),
    mgf1: { md: forge.md.sha256.create() },
  });
  return Buffer.from(decrypted, "binary");
}

function deriveSessionKey(premasterBuffer, clientRandomBuffer, serverRandomBuffer) {
  const salt = Buffer.concat([clientRandomBuffer, serverRandomBuffer]);
  const derived = crypto.hkdfSync("sha256", premasterBuffer, salt, Buffer.from("rgr-tls session key"), 32);
  return Buffer.from(derived);
}

function aesEncrypt(keyBuffer, plaintextBuffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    iv: iv.toString("base64"),
    tag: authTag.toString("base64"),
    data: ciphertext.toString("base64"),
  };
}

function aesDecrypt(keyBuffer, { iv, tag, data }) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer, Buffer.from(iv, "base64"));
  decipher.setAuthTag(Buffer.from(tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(data, "base64")), decipher.final()]);
}

function randomId(bytes = 16) {
  return crypto.randomBytes(bytes).toString("hex");
}

module.exports = {
  generateKeyPair,
  createSelfSignedCertificate,
  createCaSignedCertificate,
  createCsr,
  verifyCsr,
  getCommonName,
  publicKeyToPem,
  publicKeyFromPem,
  certFromPem,
  publicKeyFromCertPem,
  verifyCertificateChain,
  rsaEncrypt,
  rsaDecrypt,
  deriveSessionKey,
  aesEncrypt,
  aesDecrypt,
  randomId,
};

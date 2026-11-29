const net = require("net");
const fs = require("fs");
const readline = require("readline");
const cryptoUtils = require("../src/crypto-utils");
const { channelFromSocket } = require("../src/channel");
const { sendMessage, createFrameReader } = require("../src/framing");
const { performServerSide, performClientSide } = require("../src/handshake");
const topo = require("./topology-config");
const broadcastLib = require("./broadcast");

const selfId = process.argv[2];
if (!selfId || !topo.NODES[selfId]) {
  console.error(`Використання: node topology/node.js <NODE_ID>  (одне з: ${Object.keys(topo.NODES).join(", ")})`);
  process.exit(1);
}

const selfConfig = topo.NODES[selfId];
const isHost = selfConfig.level === 2;
const RADIO_LINK_OPTS = { chunkSize: 32, chunkDelayMs: 20 };

const neighborChannels = new Map(); // neighborId -> Channel
const nextHopTable = topo.computeNextHopTable(selfId);
const broadcastState = broadcastLib.createBroadcastState();
const routedSessions = new Map(); // peerId -> { channel, sessionKey }

let myKeyPair = null;
let myCertPem = null;
let rootCertPem = null;

function log(msg) {
  console.log(`[${selfId}] ${msg}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function makeRoutedChannel(peerId) {
  const listeners = [];
  return {
    send(obj) {
      const envelope = { kind: "ROUTE", src: selfId, dest: peerId, payload: obj };
      const hop = nextHopTable[peerId];
      const physical = neighborChannels.get(hop);
      if (!physical) throw new Error(`немає маршруту до ${peerId} (next hop ${hop} не підключений)`);
      return physical.send(envelope);
    },
    onMessage(cb) {
      listeners.push(cb);
      return () => {
        const i = listeners.indexOf(cb);
        if (i !== -1) listeners.splice(i, 1);
      };
    },
    _deliver(payload) {
      for (const cb of listeners.slice()) cb(payload);
    },
  };
}

function getOrCreateRoutedSession(peerId) {
  if (!routedSessions.has(peerId)) {
    routedSessions.set(peerId, { channel: makeRoutedChannel(peerId), sessionKey: null });
  }
  return routedSessions.get(peerId);
}

function attachAppDataListener(session, peerId) {
  session.channel.onMessage((msg) => {
    if (msg.type !== "APP_DATA") return;
    const text = cryptoUtils.aesDecrypt(session.sessionKey, msg).toString("utf-8");
    log(`[захищені дані від ${peerId}] ${text}`);
  });
}

function handleRouteEnvelope(envelope, fromNeighborId) {
  if (envelope.dest !== selfId) {
    const hop = nextHopTable[envelope.dest];
    const physical = hop && neighborChannels.get(hop);
    if (!physical) {
      log(`немає маршруту до ${envelope.dest} — пакет відкинуто`);
      return;
    }
    log(`РЕЛЕЙ: ${envelope.src} -> ${envelope.dest} (наступний хоп: ${hop}); payload не розшифровується`);
    physical.send(envelope);
    return;
  }

  const peerId = envelope.src;
  const existing = routedSessions.get(peerId);

  if (!existing && isHost && envelope.payload && envelope.payload.type === "CLIENT_HELLO") {
    const session = getOrCreateRoutedSession(peerId);
    log(`нова вхідна сесія рукостискання від ${peerId}`);
    performServerSide(session.channel, {
      keyPair: myKeyPair,
      certPem: myCertPem,
      log: (m) => log(`[рукостискання з ${peerId}] ${m}`),
    })
      .then(({ sessionKey }) => {
        session.sessionKey = sessionKey;
        attachAppDataListener(session, peerId);
      })
      .catch((e) => log(`рукостискання з ${peerId} провалено: ${e.message}`));
    session.channel._deliver(envelope.payload);
    return;
  }

  if (existing) {
    existing.channel._deliver(envelope.payload);
  } else {
    log(`отримано ROUTE від ${peerId}, але немає активної сесії й це не CLIENT_HELLO — ігноную`);
  }
}

function wireUpPhysicalChannel(neighborId, socket) {
  const channel = channelFromSocket(socket, {
    ...RADIO_LINK_OPTS,
    onFragment: (f) => log(`  [радіо-лінк -> ${neighborId}] пакет ${f.index}/${f.total} (${f.bytes} байт)`),
  });
  neighborChannels.set(neighborId, channel);
  channel.onMessage((envelope) => {
    if (envelope.kind === "ROUTE") {
      handleRouteEnvelope(envelope, neighborId);
    } else if (envelope.kind === "BROADCAST") {
      broadcastLib.handleIncomingBroadcast({
        envelope,
        fromNeighborId: neighborId,
        selfId,
        neighborChannels,
        state: broadcastState,
        isHost,
        log,
      });
    }
  });
  socket.on("close", () => neighborChannels.delete(neighborId));
  log(
    `фізичний лінк із ${neighborId} готовий (пакети по ${RADIO_LINK_OPTS.chunkSize} байт, затримка ${RADIO_LINK_OPTS.chunkDelayMs}мс — імітація повільного радіоканалу)`
  );
}

function startListening() {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      const feedHello = createFrameReader((msg) => {
        if (msg.type === "HELLO") {
          socket.removeListener("data", feedHello);
          wireUpPhysicalChannel(msg.nodeId, socket);
        }
      });
      socket.on("data", feedHello);
    });
    server.listen(selfConfig.port, () => {
      log(`слухає порт ${selfConfig.port}`);
      resolve();
    });
  });
}

async function connectToParent(parentId, attempt = 1) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(topo.NODES[parentId].port, "127.0.0.1");
    socket.once("connect", () => {
      wireUpPhysicalChannel(parentId, socket);
      sendMessage(socket, { type: "HELLO", nodeId: selfId }, { chunkSize: 65536, chunkDelayMs: 0 }).then(resolve);
    });
    socket.once("error", async (e) => {
      if (attempt >= 20) return reject(e);
      await sleep(250);
      resolve(connectToParent(parentId, attempt + 1));
    });
  });
}

async function requestCertificateFromCa(attempt = 1) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(topo.CA_PORT, "127.0.0.1");
    socket.once("connect", () => {
      const channel = channelFromSocket(socket, { chunkSize: 65536, chunkDelayMs: 0 });
      channel.onMessage((msg) => {
        if (msg.type === "CERT_ISSUED") {
          myCertPem = msg.certPem;
          rootCertPem = msg.rootCertPem;
          log(`отримано CA-підписаний сертифікат (${myCertPem.length} байт PEM)`);
          socket.end();
          resolve();
        } else if (msg.type === "CSR_REJECTED") {
          socket.end();
          reject(new Error(`CA відхилила CSR: ${msg.reason}`));
        }
      });
      const csrPem = cryptoUtils.createCsr(myKeyPair, selfId);
      channel.send({ type: "CSR", csrPem });
    });
    socket.once("error", async (e) => {
      if (attempt >= 20) return reject(e);
      await sleep(250);
      resolve(requestCertificateFromCa(attempt + 1));
    });
  });
}

async function main() {
  myKeyPair = cryptoUtils.generateKeyPair();
  log("згенеровано RSA-2048 ключову пару вузла");

  await startListening();

  if (isHost) {
    await requestCertificateFromCa();
  }

  for (const parentId of selfConfig.parents) {
    await connectToParent(parentId);
    log(`під'єднано до батьківського вузла ${parentId}`);
  }

  if (!isHost) {
    log("вузол готовий (чистий релей — не бере участі в рукостисканні, лише маршрутизує байти)");
    return;
  }

  log("вузол готовий. Команди: connect <peerId> | broadcast <текст> | <текст> (чат на активну сесію) | file:<шлях>");

  let activePeerId = null;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

  rl.on("line", async (line) => {
    try {
      if (line.startsWith("connect ")) {
        const peerId = line.slice(8).trim();
        const session = getOrCreateRoutedSession(peerId);
        const { sessionKey } = await performClientSide(session.channel, {
          rootCertPem,
          expectedCommonName: peerId,
          log: (m) => log(`[рукостискання з ${peerId}] ${m}`),
        });
        session.sessionKey = sessionKey;
        attachAppDataListener(session, peerId);
        activePeerId = peerId;
        log(`активна сесія тепер: ${peerId}`);
      } else if (line.startsWith("broadcast ")) {
        broadcastLib.initiateBroadcast({ selfId, message: line.slice(10), neighborChannels, log });
      } else if (activePeerId) {
        const session = routedSessions.get(activePeerId);
        if (!session || !session.sessionKey) {
          log("немає готової сесії — спочатку 'connect <peerId>'");
          return;
        }
        let text = line;
        if (line.startsWith("file:")) {
          text = fs.readFileSync(line.slice(5).trim(), "utf-8");
        }
        const payload = cryptoUtils.aesEncrypt(session.sessionKey, Buffer.from(text, "utf-8"));
        await session.channel.send({ type: "APP_DATA", ...payload });
        log(`надіслано ${activePeerId} (AES-256-GCM)`);
      } else {
        log("немає активної сесії — спочатку 'connect <peerId>' або 'broadcast <текст>'");
      }
    } catch (e) {
      log(`помилка: ${e.message}`);
    }
  });
}

main().catch((e) => {
  console.error(`[${selfId}] фатальна помилка: ${e.message}`);
  process.exit(1);
});

const cryptoUtils = require("../src/crypto-utils");

/** One-to-all broadcast over a tree with redundant links: flood + reverse-path forwarding,
 *  deduplicated by broadcastId so the extra fat-tree core links never cause duplicate delivery. */
function createBroadcastState() {
  return { seen: new Set() };
}

function initiateBroadcast({ selfId, message, neighborChannels, log = () => {} }) {
  const broadcastId = cryptoUtils.randomId(8);
  const envelope = { kind: "BROADCAST", broadcastId, src: selfId, message };
  log(`Ініціюю BROADCAST (id=${broadcastId}): "${message}"`);
  for (const [neighborId, channel] of neighborChannels) {
    channel.send(envelope);
    log(`  -> переслано сусіду ${neighborId}`);
  }
  return broadcastId;
}

/** Called by a node when any BROADCAST envelope arrives on one of its physical links. */
function handleIncomingBroadcast({ envelope, fromNeighborId, selfId, neighborChannels, state, isHost, log = () => {} }) {
  if (state.seen.has(envelope.broadcastId)) {
    log(`BROADCAST id=${envelope.broadcastId} вже бачено раніше — ігнорую (дедуплікація)`);
    return;
  }
  state.seen.add(envelope.broadcastId);

  if (isHost) {
    log(`*** ОТРИМАНО BROADCAST від ${envelope.src} (id=${envelope.broadcastId}): "${envelope.message}" ***`);
    return;
  }

  log(`Пересилаю BROADCAST id=${envelope.broadcastId} від ${envelope.src} усім сусідам, крім ${fromNeighborId}`);
  for (const [neighborId, channel] of neighborChannels) {
    if (neighborId === fromNeighborId) continue;
    channel.send(envelope);
    log(`  -> переслано сусіду ${neighborId}`);
  }
}

module.exports = { createBroadcastState, initiateBroadcast, handleIncomingBroadcast };

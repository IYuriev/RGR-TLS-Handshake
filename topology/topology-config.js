// Мінімальне "жирне дерево" (fat tree), що задовольняє "5 і більше нод":
//
//                 C1        C2            <- core switches (рівень 0)
//                /  \      /  \
//               A1 ---\  /--- A2          <- aggregation switches (рівень 1),
//               |  \   \/   /  |             кожен з'єднаний з ОБОМА core — це й
//               |   \  /\  /   |             дублювання шляхів ("жирність" дерева)
//               H1  H2  H3  H4             <- leaf hosts (рівень 2)
//
// Хости спілкуються лише через світчі (топологія НЕ повнозв'язна) — потрібна
// маршрутизація. Кожен A має 2 рівнозначні шляхи до будь-якого іншого A/H —
// це і є надлишковість "жирного дерева", яку окремо використовує broadcast
// (що розсилає усіма лінками з дедуплікацією), тоді як для юнікаст-рукостискання
// next-hop обирається детерміновано (перша знайдена BFS-дуга).

const CA_PORT = 5500; // 5000 конфліктує з macOS AirPlay Receiver (ControlCenter)

const NODES = {
  C1: { level: 0, port: 5001, parents: [] },
  C2: { level: 0, port: 5002, parents: [] },
  A1: { level: 1, port: 5011, parents: ["C1", "C2"] },
  A2: { level: 1, port: 5012, parents: ["C1", "C2"] },
  H1: { level: 2, port: 5021, parents: ["A1"] },
  H2: { level: 2, port: 5022, parents: ["A1"] },
  H3: { level: 2, port: 5023, parents: ["A2"] },
  H4: { level: 2, port: 5024, parents: ["A2"] },
};

const HOST_IDS = Object.keys(NODES).filter((id) => NODES[id].level === 2);
const SWITCH_IDS = Object.keys(NODES).filter((id) => NODES[id].level < 2);

function neighborsOf(nodeId) {
  const node = NODES[nodeId];
  const children = Object.keys(NODES).filter((id) => NODES[id].parents.includes(nodeId));
  return [...node.parents, ...children];
}

function buildAdjacency() {
  const adjacency = {};
  for (const id of Object.keys(NODES)) adjacency[id] = new Set();
  for (const id of Object.keys(NODES)) {
    for (const parent of NODES[id].parents) {
      adjacency[id].add(parent);
      adjacency[parent].add(id);
    }
  }
  return adjacency;
}

/** BFS from `sourceId` over the static topology graph -> { targetId: nextHopNeighborId }. */
function computeNextHopTable(sourceId) {
  const adjacency = buildAdjacency();
  const nextHop = {};
  const visited = new Set([sourceId]);
  const bfsQueue = [];

  for (const neighbor of adjacency[sourceId]) {
    visited.add(neighbor);
    nextHop[neighbor] = neighbor;
    bfsQueue.push(neighbor);
  }

  while (bfsQueue.length) {
    const current = bfsQueue.shift();
    for (const neighbor of adjacency[current]) {
      if (!visited.has(neighbor)) {
        visited.add(neighbor);
        nextHop[neighbor] = nextHop[current];
        bfsQueue.push(neighbor);
      }
    }
  }

  return nextHop;
}

module.exports = { CA_PORT, NODES, HOST_IDS, SWITCH_IDS, neighborsOf, buildAdjacency, computeNextHopTable };

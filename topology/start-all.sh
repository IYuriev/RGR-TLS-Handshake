#!/bin/bash
# Піднімає CA-сервер і всі вузли "жирного дерева", крім H1 — його зручніше
# запускати окремо, інтерактивно, в сусідньому вікні термінала (там і
# вводяться команди connect/broadcast). Логи фонових вузлів — /tmp/rgr_logs/*.log.

cd "$(dirname "$0")/.."
mkdir -p /tmp/rgr_logs

node topology/ca-server.js > /tmp/rgr_logs/ca.log 2>&1 &
sleep 1

node topology/node.js C1 > /tmp/rgr_logs/C1.log 2>&1 &
node topology/node.js C2 > /tmp/rgr_logs/C2.log 2>&1 &
sleep 1

node topology/node.js A1 > /tmp/rgr_logs/A1.log 2>&1 &
node topology/node.js A2 > /tmp/rgr_logs/A2.log 2>&1 &
sleep 1

node topology/node.js H2 < /dev/null > /tmp/rgr_logs/H2.log 2>&1 &
node topology/node.js H3 < /dev/null > /tmp/rgr_logs/H3.log 2>&1 &
node topology/node.js H4 < /dev/null > /tmp/rgr_logs/H4.log 2>&1 &

sleep 2
echo "Фонові вузли (CA, C1, C2, A1, A2, H2, H3, H4) запущені — логи в /tmp/rgr_logs/*.log"
echo "Тепер в іншому вікні запусти:  node topology/node.js H1"

# HashRing

Interactive **Consistent Hash Ring & Rebalance Simulator** built as a zero-dependency Cloudflare Worker.

## Features
- **FNV-1a 32-bit Consistent Hashing**: Deterministic ring placement with configurable virtual nodes per physical node.
- **SVG Ring Visualization**: Real-time angular plot of virtual nodes and key lookup markers.
- **Rebalance Delta**: Add or fail nodes to measure exact key migration percentage vs. theoretical `1/N` movement.
- **Load Skew Metrics**: Computes standard deviation and maximum skew across nodes.

## API
- `GET /health` → `{"ok":true}`
- `POST /api/simulate` → Accepts `{ nodes, vnodes, sampleKeys, testKey, compareNodes }` and returns ring points, key distribution, lookup placement, and rebalance statistics.
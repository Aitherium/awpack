import fs from "node:fs";
import crypto from "node:crypto";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

const WASM_PATH = process.argv[2] || "/opt/aither-cai/state/math-swarm/native/awzeal_micromath.wasm";
const TOTAL = Number(process.argv[3] || 100000);
const THREADS = Number(process.argv[4] || 16);
const SEED = 20261208;

if (isMainThread) {
  const wasmBytes = fs.readFileSync(WASM_PATH);
  const t0 = performance.now();
  const perWorker = Math.floor(TOTAL / THREADS);
  let done = 0;
  let totalVerified = 0;
  let totalShaChecked = 0;
  const allHits = [];

  for (let w = 0; w < THREADS; w++) {
    const startId = w * perWorker + 1;
    const count = (w === THREADS - 1) ? (TOTAL - w * perWorker) : perWorker;
    const worker = new Worker(new URL(import.meta.url), {
      workerData: { wasmBytes, startId, count, seed: SEED },
    });
    worker.on("message", (msg) => {
      totalVerified += msg.count;
      totalShaChecked += msg.shaChecked;
      for (const h of msg.hits) allHits.push(h);
      done++;
      if (done === THREADS) {
        const elapsedSec = (performance.now() - t0) / 1000;
        allHits.sort((x, y) => y.q_micro - x.q_micro);
        console.log(JSON.stringify({
          plane: "isolated_wasm_instances",
          wasm_bytes: wasmBytes.length,
          agents_instantiated_and_torn_down: totalVerified,
          sha256_proofs_verified: totalShaChecked,
          threads: THREADS,
          elapsed_s: Number(elapsedSec.toFixed(3)),
          isolated_spawns_per_sec: Number((totalVerified / elapsedSec).toFixed(1)),
          hits_above_1_30: allHits.length,
          top_5_hits: allHits.slice(0, 5),
        }, null, 2));
      }
    });
    worker.on("error", (err) => { console.error(err); process.exit(1); });
  }
} else {
  const { wasmBytes, startId, count, seed } = workerData;
  const mod = new WebAssembly.Module(wasmBytes);
  const dec = new TextDecoder();
  const hits = [];
  let shaChecked = 0;

  for (let i = 0; i < count; i++) {
    const agentId = startId + i;
    // BRAND-NEW ISOLATED WebAssembly.Instance (fresh linear memory page per agent!)
    const inst = new WebAssembly.Instance(mod, {});
    const qMicro = inst.exports.run_agent(agentId, seed);
    if (qMicro >= 1300000 || i < 10) {
      const ptr = inst.exports.out_ptr();
      const len = inst.exports.out_len();
      const mem = new Uint8Array(inst.exports.memory.buffer, ptr, len);
      const rec = JSON.parse(dec.decode(mem));
      const canon = `${rec.did}|${rec.a}|${rec.b}|${rec.c}|${rec.rad}|${rec.q_micro}`;
      const expected = crypto.createHash("sha256").update(canon).digest("hex");
      if (rec.proof_sha256 !== expected) {
        throw new Error(`SHA-256 mismatch for ${rec.did}`);
      }
      shaChecked++;
      if (qMicro >= 1300000) hits.push(rec);
    }
  }
  parentPort.postMessage({ count, shaChecked, hits });
}

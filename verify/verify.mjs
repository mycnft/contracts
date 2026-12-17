// Check that a MyCNFT deployment is exactly the code in this repository.
//
//   node verify.mjs <deployment.json>                       rebuild script hashes from ../plutus.json
//   node verify.mjs <deployment.json> --chain               + compare reference scripts on chain
//                                                             (CHAIN_API_URL, CHAIN_API_KEY[, CHAIN_API_AUTH];
//                                                              any Blockfrost-compatible API)
//   node verify.mjs <deployment.json> --artist <id> <pid>   is <pid> the genuine policy of artist <id>?
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { applyParamsToScript, Constr, validatorToScriptHash } from "@lucid-evolution/lucid";

const here = path.dirname(fileURLToPath(import.meta.url));
const [file, ...rest] = process.argv.slice(2);
if (!file) { console.error("usage: node verify.mjs <deployment.json> [--chain] [--artist <id_hex> <policy_id>]"); process.exit(2); }
const d = JSON.parse(fs.readFileSync(file, "utf8"));
const bp = JSON.parse(fs.readFileSync(path.join(here, "..", "plutus.json"), "utf8"));

const code = (title) => {
  const v = bp.validators.find((x) => x.title === title);
  if (!v) throw new Error(`validator ${title} not in plutus.json`);
  return v.compiledCode;
};
const make = (title, params) => {
  const script = applyParamsToScript(code(title), params);
  return { script, hash: validatorToScriptHash({ type: "PlutusV3", script }) };
};

const cfg = make("config.config.mint", [new Constr(0, [d.config.seed.txHash, BigInt(d.config.seed.outputIndex)])]);
const cards = make("cards.cards.mint", [cfg.hash]);
const vault = make("vault.vault.spend", [cfg.hash]);
const listing = make("listing.listing.spend", [cfg.hash, cards.hash, vault.hash]);
const built = { config: cfg, cards, vault, listing };

let bad = 0;
const line = (ok, text) => { if (!ok) bad++; console.log(`${ok ? "ok  " : "FAIL"} ${text}`); };

console.log(`${d.network} — ${d.contracts}`);
for (const [k, s] of Object.entries(built)) line(s.hash === d.scripts[k].hash, `${k.padEnd(8)} ${s.hash}`);
line(cfg.hash === d.config.policyId, `config policy id = config script hash`);

if (rest[0] === "--artist") {
  const [id, pid] = rest.slice(1);
  const a = make("artist.artist.mint", [id.toLowerCase(), cfg.hash, cards.hash, listing.hash, vault.hash]);
  line(a.hash === String(pid).toLowerCase(), `artist ${id}: genuine policy ${a.hash}${a.hash === pid ? "" : ` (given ${pid})`}`);
}

if (rest.includes("--chain")) {
  const url = (process.env.CHAIN_API_URL || "").replace(/\/+$/, "");
  const key = process.env.CHAIN_API_KEY || "";
  if (!url) { console.error("set CHAIN_API_URL (and CHAIN_API_KEY)"); process.exit(2); }
  const auth = process.env.CHAIN_API_AUTH || (!key ? "none" : /dmtr\.host|demeter\.run/.test(url) ? "dmtr-api-key" : "project_id");
  const headers = auth === "project_id" ? { project_id: key } : auth === "dmtr-api-key" ? { "dmtr-api-key": key } : {};
  for (const [k, ref] of Object.entries(d.referenceScripts || {})) {
    const r = await fetch(`${url}/txs/${ref.txHash}/utxos`, { headers });
    if (!r.ok) { line(false, `reference ${k}: HTTP ${r.status}`); continue; }
    const out = (await r.json()).outputs.find((o) => o.output_index === ref.outputIndex);
    line(out?.reference_script_hash === built[k].hash, `reference ${k.padEnd(8)} ${ref.txHash}#${ref.outputIndex} → ${out?.reference_script_hash ?? "none"}`);
  }
}

console.log(bad ? `\n${bad} check(s) failed.` : "\nAll checks passed.");
process.exit(bad ? 1 : 0);

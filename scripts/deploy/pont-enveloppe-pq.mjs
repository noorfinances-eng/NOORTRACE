#!/usr/bin/env node
// Pont JSON-RPC local pour les scripts Hardhat (deploy:noorcore,
// e2e:noorcore) devant une chaîne noorchain 2.1 à double signature des
// transactions (CT-4 EX-8.15, complément du 2026-12-28). Hardhat signe en
// secp256k1 et soumet `eth_sendRawTransaction` ; le pont pose la seconde
// signature : il soumet au nœud l'enveloppe `0x4E ‖ RLP([transaction signée,
// signature ML-DSA-65])`. Toute autre requête est relayée telle quelle.
//
//   NOORTRACE_GRAINES_PQ=<fichier 0600> NOOR_PRIVATE_KEY=0x… \
//     node scripts/deploy/pont-enveloppe-pq.mjs [--noeud http://127.0.0.1:8645] [--ecoute 8655]
//   NOOR_RPC_URL=http://127.0.0.1:8655 npm run deploy:noorcore
//
// - Graines : le fichier que désigne NOORTRACE_GRAINES_PQ, lisible de son
//   seul propriétaire (`{ "version": 0, "seeds": { "<adresse>": "<64
//   hexadécimaux>" }, "development_label": … }`, scripts/lib/enveloppe-pq.mjs ;
//   `development_label` est admis ici : ce pont ne sert qu'une instance de
//   développement, il n'écoute que la boucle locale et refuse un nœud distant).
// - Liaison : au démarrage, le compte de NOOR_PRIVATE_KEY est lié au registre
//   natif s'il ne l'est pas (appel `bind` sous enveloppe). La liaison consomme
//   un nonce : elle ne peut donc pas se faire au passage d'une transaction
//   que Hardhat a déjà signée ; un expéditeur non lié y est refusé.
// - Un expéditeur sans graine : sa transaction est relayée nue.

import fs from "node:fs";
import http from "node:http";
import { Transaction, Wallet } from "ethers";
import * as C from "../lib/conventions-registre.mjs";
import * as PQ from "../lib/enveloppe-pq.mjs";

function option(nom, defaut) {
  const i = process.argv.indexOf(nom);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : defaut;
}

function arreter(message) {
  process.stderr.write(`pont-enveloppe-pq : ${message}\n`);
  process.exit(2);
}

const noeud = option("--noeud", "http://127.0.0.1:8645");
const port = Number(option("--ecoute", "8655"));
{
  const u = new URL(noeud);
  if (!["127.0.0.1", "localhost", "[::1]"].includes(u.hostname)) arreter(`--noeud ${noeud} : seul un nœud de la boucle locale est admis (pont de développement)`);
  if (!Number.isInteger(port) || port < 1 || port > 65535) arreter("--ecoute : port attendu");
}

const fGraines = process.env.NOORTRACE_GRAINES_PQ;
if (!fGraines) arreter("NOORTRACE_GRAINES_PQ absent");
const st = fs.statSync(fGraines, { throwIfNoEntry: false });
if (!st || !st.isFile()) arreter(`NOORTRACE_GRAINES_PQ : ${fGraines} absent`);
if ((st.mode & 0o077) !== 0) arreter(`NOORTRACE_GRAINES_PQ : ${fGraines} lisible par d'autres que son propriétaire ; chmod 600`);
let graines;
try {
  graines = PQ.lireGraines(JSON.parse(fs.readFileSync(fGraines, "utf8")), { developpement: true });
} catch (e) {
  arreter(`NOORTRACE_GRAINES_PQ : ${e.message}`);
}

let suivant = 1;
async function rpc(methode, params) {
  const r = await fetch(noeud, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: suivant++, method: methode, params }) });
  const j = await r.json();
  if (j.error) throw Object.assign(new Error(`${methode} : ${j.error.message}`), { rpc: j.error });
  return j.result;
}

const etat = async (adresse, graine) => PQ.etatLiaison(await rpc("eth_call", [PQ.appelCleLiee(adresse), "latest"]), graine);

/** Lie le compte de NOOR_PRIVATE_KEY s'il a une graine et n'est pas lié. */
async function lierDeployeur() {
  if (!process.env.NOOR_PRIVATE_KEY) return;
  const w = new Wallet(process.env.NOOR_PRIVATE_KEY);
  const graine = graines(w.address);
  if (graine === null) return;
  const avant = await etat(w.address, graine);
  if (avant === "liee") return;
  if (avant === "autre") arreter(`${w.address} est lié au registre post-quantique sous une autre clé ML-DSA-65 que celle de sa graine`);
  const evmChainId = Number(BigInt(await rpc("eth_chainId", [])));
  const liaison = PQ.appelLiaison({ evmChainId, adresse: w.address, clePrivee: w.privateKey, graine });
  const nonce = BigInt(await rpc("eth_getTransactionCount", [w.address, "pending"]));
  const signee = C.signerTransaction({ chain_id: evmChainId, nonce, max_priority_fee_per_gas: 1n, max_fee_per_gas: 1n, gas_limit: 3000000, to: liaison.to, value: 0n, data: liaison.data }, w.privateKey);
  await rpc("eth_sendRawTransaction", [PQ.envelopperTransaction(signee.raw_transaction, graine)]);
  const limite = Date.now() + 60000;
  for (;;) {
    const recu = await rpc("eth_getTransactionReceipt", [signee.transaction_hash]);
    if (recu && recu.status !== "0x1") arreter(`liaison de ${w.address} annulée (${signee.transaction_hash})`);
    if (recu && (await etat(w.address, graine)) === "liee") break;
    if (Date.now() > limite) arreter(`liaison de ${w.address} : aucun reçu pour ${signee.transaction_hash} en 60 s`);
    await new Promise((r) => setTimeout(r, 200));
  }
  process.stderr.write(`pont-enveloppe-pq : ${w.address} lié au registre post-quantique (${signee.transaction_hash})\n`);
}

async function traiter(requete) {
  if (requete?.method !== "eth_sendRawTransaction" || !Array.isArray(requete.params) || typeof requete.params[0] !== "string") return requete;
  const from = Transaction.from(requete.params[0]).from;
  const graine = from ? graines(from) : null;
  if (graine === null) return requete;
  const e = await etat(from, graine);
  if (e !== "liee") throw Object.assign(new Error(`${from} ${e === "autre" ? "est lié sous une autre clé ML-DSA-65 que celle de sa graine" : "n'est pas lié au registre post-quantique : seul le compte de NOOR_PRIVATE_KEY est lié par ce pont, à son démarrage"}`), { rpc: { code: -32000 } });
  return { ...requete, params: [PQ.envelopperTransaction(requete.params[0], graine)] };
}

const serveur = http.createServer((req, res) => {
  const morceaux = [];
  req.on("data", (d) => morceaux.push(d));
  req.on("end", async () => {
    let corps;
    let entree = null;
    try {
      entree = JSON.parse(Buffer.concat(morceaux).toString("utf8"));
      const sortie = Array.isArray(entree) ? await Promise.all(entree.map(traiter)) : await traiter(entree);
      const r = await fetch(noeud, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(sortie) });
      corps = Buffer.from(await r.arrayBuffer());
    } catch (e) {
      const erreur = { code: e?.rpc?.code ?? -32000, message: `pont-enveloppe-pq : ${String(e?.message ?? e).slice(0, 300)}` };
      const un = (q) => ({ jsonrpc: "2.0", id: q?.id ?? null, error: erreur });
      corps = Buffer.from(JSON.stringify(Array.isArray(entree) ? entree.map(un) : un(entree)));
    }
    res.writeHead(200, { "content-type": "application/json", "content-length": corps.length });
    res.end(corps);
  });
});

await lierDeployeur();
serveur.listen(port, "127.0.0.1", () => process.stderr.write(`pont-enveloppe-pq : écoute http://127.0.0.1:${port}, nœud ${noeud}\n`));
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => serveur.close(() => process.exit(0)));

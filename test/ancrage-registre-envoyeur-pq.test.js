// Composant d'ancrage, registre : `Envoyeur` sur une chaîne à double
// signature des transactions (noorchain 2.1, lot E5). Liaison de la clé de
// chaîne au registre natif NOORPQREG avant le premier envoi, enveloppe 0x4E à
// la soumission, et contrôle CP-4 d'une capture dont la proposition porte
// l'enveloppe alors que l'en-tête compte la transaction intérieure.
//
// Deux sources : le nœud factice (test/fixtures/ancrage-registre/
// noeud-factice.mjs), qui reproduit les refus observés sur la chaîne réelle,
// et une capture RÉELLE prise le 28 décembre 2026 sur le réseau de
// développement post-quantique (test/fixtures/ancrage-registre/
// ancre-enveloppee/ : bloc 7038, quatre validateurs à double clé).

import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { sha256, keccak256, utf8, hexVersOctets } from "@noortrace/noyau";
import * as R from "@noortrace/ancrage/registre";
import * as C from "../scripts/lib/conventions-registre.mjs";
import { rlp } from "../scripts/lib/registre.mjs";
import { NoeudFactice, validateursEssai } from "./fixtures/ancrage-registre/noeud-factice.mjs";

const RACINE = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const lireJson = (p) => JSON.parse(fs.readFileSync(path.join(RACINE, p), "utf8"));
const CONSTANTES = lireJson("spec/vecteurs/ct-4/constantes.json");
const POINTS = ["http://127.0.0.1:8645", "http://127.0.0.1:8646", "http://127.0.0.1:8647", "http://127.0.0.1:8648"];
const CONTRATS = {
  attestation_registry: CONSTANTES.contracts.attestation_registry,
  period_registry: CONSTANTES.contracts.period_registry,
  recorder_registry: CONSTANTES.contracts.recorder_registry,
};
const ORG = CONSTANTES.organisation.org_id;
const JOURNAL = CONSTANTES.journal.journal_id;
const JOURNAL_REF = "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b";
const K2 = "0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff";
const K3 = "0x3feb86ac4d6d8c054bef224f131f0276d2f1c9c9db2a6ce06adec173378d8867";
const ED25519_01 = CONSTANTES.recorders[0].public_key;
const CLE_CHAINE = new R.SignataireChaineFichier(sha256(utf8("noortrace/ancrage/test/cle-chaine-01")));
const ADRESSE = CLE_CHAINE.adresse().toLowerCase();
const GRAINE = sha256(utf8("noortrace/ancrage/test/graine-pq-01"));
const AUTRE_GRAINE = sha256(utf8("noortrace/ancrage/test/graine-pq-02"));
const hex = (o) => "0x" + Buffer.from(o).toString("hex");

const REPERTOIRES = [];

function contexte({ signatairePq = () => null, repertoire = null, noeud = null, transport = (honnete) => honnete } = {}) {
  const n = noeud ?? new NoeudFactice({ validateurs: validateursEssai(CONSTANTES), points: POINTS, contrats: CONTRATS });
  const rpc = new R.ClientRpc({ points: POINTS, transport: transport(n.transport(), n), identifiants: Object.fromEntries(POINTS.map((p, k) => [p, `v${k + 1}`])) });
  const rep = repertoire ?? fs.mkdtempSync(path.join(os.tmpdir(), "ancrage-registre-envoyeur-"));
  if (!repertoire) REPERTOIRES.push(rep);
  let monotone = 0;
  const horloge = { murale: () => Date.UTC(2026, 11, 28, 12, 0, 0) + monotone, monotone: () => monotone };
  const attendre = async (ms) => { monotone += ms; };
  const jeux = { validators: validateursEssai(CONSTANTES).validators, source: "jeu d'essai de CT-4 annexe A.2" };
  const instance = { evmChainId: 2124, bftChainId: "noortrace-2124-dev", contrats: CONTRATS, fees: { gas_limit: 3000000, gas_limit_max: 16777216 }, jeux };
  const journal = [];
  const envoyeur = new R.Envoyeur({ rpc, repertoireEnvois: rep, instance, horloge, attendre, delais: { recuMs: 2000, sondageMs: 500 }, journal: (niveau, evenement, champs) => journal.push({ niveau, evenement, champs }), signatairePq });
  if (!noeud) {
    n.approvisionner(CLE_CHAINE.adresse(), 4719000000n);
    n.inscrire({ orgId: ORG, chainKey: CLE_CHAINE.adresse(), ed25519PubKey: ED25519_01, journalId: JOURNAL });
  }
  return { noeud: n, repertoire: rep, envoyeur, journal };
}

const ancrer = (c, objet = K2) => c.envoyeur.ancrer({ orgId: ORG, journalId: JOURNAL_REF, objet, docType: R.DOC_TYPE_POINT_DE_CONTROLE, cle: CLE_CHAINE, clePublique: ED25519_01 });
const graineDeLaCle = (a) => (a === ADRESSE ? GRAINE : null);
// Chaque transaction est soumise aux quatre points (EX-8.15) : `soumises` rend les octets distincts, dans l'ordre.
const soumises = (c) => [...new Set(c.noeud.soumis)];
const types = (c) => soumises(c).map((s) => s.slice(0, 4));

describe("ancrage, registre : Envoyeur sur une chaîne à double signature des transactions (noorchain 2.1, enveloppe 0x4E, registre NOORPQREG)", function () {
  after(function () {
    for (const r of REPERTOIRES) fs.rmSync(r, { recursive: true, force: true });
  });

  it("sans graine : la transaction part nue, comme avant, et rien n'est lu au registre post-quantique", async function () {
    const c = contexte();
    const r = await ancrer(c);
    expect(r.type, JSON.stringify(r)).to.equal("inclusion_registre");
    expect(types(c)).to.deep.equal(["0x02"]);
    expect(c.envoyeur.aSignatairePq(ADRESSE)).to.equal(false);
    expect(c.noeud.clesPq.size).to.equal(0);
  });

  it("avec une graine, clé non liée : l'appel bind part d'abord sous enveloppe, la clé est relue au registre, puis l'ancre part sous enveloppe ; le fichier d'envoi et le hachage restent ceux de la transaction intérieure ; la capture réussit", async function () {
    const c = contexte({ signatairePq: graineDeLaCle });
    const r = await ancrer(c);
    expect(r.type, JSON.stringify(r)).to.equal("inclusion_registre");
    expect(types(c)).to.deep.equal(["0x4e", "0x4e"]);
    expect(hex(c.noeud.clesPq.get(ADRESSE))).to.equal(hex(R.clePubliquePq(GRAINE)));
    // Première soumission : l'appel bind au registre natif, signé par la clé de l'appel.
    const liaison = R.lireEnveloppePq(hexVersOctets(soumises(c)[0]));
    expect(R.lireTransaction(hex(liaison.interieure)).to).to.equal(R.REGISTRE_PQ);
    // Seconde soumission : l'ancre ; l'envoi écrit porte la transaction intérieure et son hachage.
    const envoi = JSON.parse(fs.readFileSync(path.join(c.repertoire, `envoi-${r.outputs.transaction_hash}.json`), "utf8"));
    const ancre = R.lireEnveloppePq(hexVersOctets(soumises(c)[1]));
    expect(envoi.raw_transaction.slice(0, 4)).to.equal("0x02");
    expect(hex(ancre.interieure)).to.equal(envoi.raw_transaction);
    expect(hex(keccak256(ancre.interieure))).to.equal(envoi.transaction_hash).and.to.equal(r.outputs.transaction_hash);
    expect(R.verifierEnveloppePq(R.clePubliquePq(GRAINE), ancre.interieure, ancre.signature)).to.equal(true);
    expect(c.journal.filter((l) => l.evenement === "registry_pq_bound").length).to.equal(1);
    // La liaison n'écrit rien au répertoire des envois : un seul envoi, celui de l'ancre.
    expect(fs.readdirSync(c.repertoire).filter((n) => n.startsWith("envoi-")).length).to.equal(1);
    // Second envoi de la même instance : aucune nouvelle liaison.
    const r2 = await ancrer(c, K3);
    expect(r2.type, JSON.stringify(r2)).to.equal("inclusion_registre");
    expect(types(c)).to.deep.equal(["0x4e", "0x4e", "0x4e"]);
  });

  it("liaison incluse, les trois autres points ont un bloc de retard sur le nonce : l'ancre qui suit est signée au plancher (nonce de la liaison + 1) et incluse, jamais au nonce que la liaison vient de consommer (EX-8.14)", async function () {
    // Le reçu de la liaison et la relecture de la clé viennent du premier point ; les trois autres rendent encore le
    // nonce d'avant le bloc de la liaison : la valeur recoupée (deux points au moins) est ce nonce déjà consommé.
    const nonces = [];
    const transport = (honnete, n) => async (appel) => {
      const requete = JSON.parse(Buffer.from(appel.octets).toString("utf8"));
      if (requete.method === "eth_getTransactionCount" && appel.url !== POINTS[0]) {
        const reel = (n.comptes.get(requete.params[0]) ?? { nonce: 0n }).nonce;
        return { status: 200, octets: new TextEncoder().encode(JSON.stringify({ jsonrpc: "2.0", id: requete.id, result: "0x" + (reel > 0n ? reel - 1n : 0n).toString(16) })) };
      }
      if (requete.method === "eth_sendRawTransaction" && appel.url === POINTS[0]) nonces.push(R.lireTransaction(hex(R.lireEnveloppePq(hexVersOctets(requete.params[0])).interieure)).nonce);
      return honnete(appel);
    };
    const c = contexte({ signatairePq: graineDeLaCle, transport });
    const r = await ancrer(c);
    expect(r.type, JSON.stringify(r)).to.equal("inclusion_registre");
    expect(nonces).to.deep.equal([0n, 1n]);
    expect(c.journal.filter((l) => l.evenement === "registry_pq_bound").length).to.equal(1);
    // L'ancre suivante suit le plancher de l'index des envois, comme avant.
    const r2 = await ancrer(c, K3);
    expect(r2.type, JSON.stringify(r2)).to.equal("inclusion_registre");
    expect(nonces).to.deep.equal([0n, 1n, 2n]);
  });

  it("clé déjà liée à cette graine : aucune liaison envoyée ; après un redémarrage (nouvelle instance, même répertoire) les envois partent encore sous enveloppe", async function () {
    const c = contexte({ signatairePq: graineDeLaCle });
    c.noeud.clesPq.set(ADRESSE, R.clePubliquePq(GRAINE));
    expect((await ancrer(c)).type).to.equal("inclusion_registre");
    expect(types(c)).to.deep.equal(["0x4e"]);
    expect(c.journal.some((l) => l.evenement === "registry_pq_bound")).to.equal(false);
    const c2 = contexte({ signatairePq: graineDeLaCle, repertoire: c.repertoire, noeud: c.noeud });
    expect((await ancrer(c2, K3)).type).to.equal("inclusion_registre");
    expect(types(c)).to.deep.equal(["0x4e", "0x4e"]);
  });

  it("clé liée à une AUTRE clé post-quantique : cle_invalide avant tout envoi (défaut de configuration, CT-5 §9), rien n'est soumis ni écrit", async function () {
    const c = contexte({ signatairePq: graineDeLaCle });
    c.noeud.clesPq.set(ADRESSE, R.clePubliquePq(AUTRE_GRAINE));
    const r = await ancrer(c);
    expect(r.type).to.equal("echec_registre");
    expect(r.data.code).to.equal("cle_invalide");
    expect(r.outputs.cause).to.equal("liaison_post_quantique");
    expect(c.noeud.soumis).to.deep.equal([]);
    expect(fs.readdirSync(c.repertoire)).to.deep.equal([]);
    expect(c.journal.find((l) => l.evenement === "registry_pq_bind_failed").champs.code).to.equal("cle_pq_differente");
  });

  it("politique « enveloppe exigée » : une transaction nue est refusée par chaque nœud (transaction_refusee), la même clé avec sa graine est incluse", async function () {
    const nue = contexte();
    nue.noeud.pqExige = true;
    const r = await ancrer(nue);
    expect(r.type).to.equal("echec_registre");
    expect(r.data.code).to.equal("transaction_refusee");
    const c = contexte({ signatairePq: graineDeLaCle });
    c.noeud.pqExige = true;
    expect((await ancrer(c)).type).to.equal("inclusion_registre");
    expect(types(c)).to.deep.equal(["0x4e", "0x4e"]);
  });

  it("nœud factice, refus de la chaîne réelle : enveloppe d'un compte non lié qui n'est pas sa liaison, signature d'une autre graine, enveloppe illisible", async function () {
    const c = contexte();
    const tx = await R.signerTransaction(R.construireTransaction({ chain_id: 2124n, nonce: 0n, max_priority_fee_per_gas: 1n, max_fee_per_gas: 1n, gas_limit: 3000000n, to: CONTRATS.attestation_registry, value: 0n, data: new Uint8Array(4) }), CLE_CHAINE);
    const envoyer = (octets) => c.noeud.repondre(POINTS[0], { jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: [hex(octets)] });
    const brute = hexVersOctets(tx.raw_transaction);
    expect(envoyer(R.envelopperTransactionPq(brute, GRAINE)).error.message).to.match(/first transaction must be its bind call/);
    c.noeud.clesPq.set(ADRESSE, R.clePubliquePq(GRAINE));
    expect(envoyer(R.envelopperTransactionPq(brute, AUTRE_GRAINE)).error.message).to.equal("invalid post-quantum signature");
    expect(envoyer(Uint8Array.of(0x4e, 0xc0)).error.message).to.equal("invalid post-quantum envelope");
    expect(envoyer(R.envelopperTransactionPq(brute, GRAINE)).result).to.equal(tx.transaction_hash);
  });

  it("declarerSignatairePq et le constructeur refusent une graine ou une source mal formée", function () {
    const c = contexte();
    expect(() => c.envoyeur.declarerSignatairePq(ADRESSE, new Uint8Array(31))).to.throw(TypeError);
    expect(() => c.envoyeur.declarerSignatairePq("0x1234", GRAINE)).to.throw(TypeError);
    expect(() => new R.Envoyeur({ rpc: {}, repertoireEnvois: c.repertoire, instance: {}, horloge: {}, attendre: () => {}, signatairePq: "graine" })).to.throw(TypeError);
  });
});

describe("capture réelle d'une ancre sous enveloppe (réseau de développement post-quantique, bloc 7038, 28 décembre 2026) : CP-4 compare la transaction intérieure", function () {
  const REP = path.join(RACINE, "test/fixtures/ancrage-registre/ancre-enveloppee");
  const NOMS = fs.readdirSync(REP);
  const fichiers = Object.fromEntries(NOMS.map((n) => [n, fs.readFileSync(path.join(REP, n))]));
  const index = JSON.parse(fichiers["capture-7038-0-ancre.json"].toString("utf8"));
  const validateurs = JSON.parse(fichiers["validators.json"].toString("utf8"));
  const lecteurDe = (f) => ({ lire: (n) => (typeof n === "string" ? f[n] ?? null : null), existe: (n) => n in f });
  const certificat = JSON.parse(fichiers["certificat-7038.json"].toString("utf8"));
  const corps = () => JSON.parse((certificat.result ?? certificat).proposal.line).body;
  // Graine d'épreuve du compte expéditeur (compte Hardhat 0 de la mnémonique publique de test) : SHA-256 de « epreuve/<adresse> ».
  const EXPEDITEUR = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
  const GRAINE_EPREUVE = createHash("sha256").update("epreuve/" + EXPEDITEUR).digest();

  it("la proposition signée porte l'enveloppe 0x4E ; son hachage n'est pas transaction_hash, celui de la transaction intérieure l'est ; la signature ML-DSA-65 de l'enveloppe se vérifie avec la clé de l'expéditeur", function () {
    const txs = corps().txsRaw.map((t) => Uint8Array.from(Buffer.from(t, "base64")));
    expect(txs.length).to.equal(1);
    expect(txs[0][0]).to.equal(R.TYPE_ENVELOPPE_PQ);
    expect(hex(keccak256(txs[0]))).to.not.equal(index.transaction_hash);
    const lue = R.lireEnveloppePq(txs[0]);
    expect(hex(keccak256(lue.interieure))).to.equal(index.transaction_hash);
    expect(R.lireTransaction(hex(lue.interieure)).from).to.equal(EXPEDITEUR);
    expect(R.verifierEnveloppePq(R.clePubliquePq(GRAINE_EPREUVE), lue.interieure, lue.signature)).to.equal(true);
    const bloc = JSON.parse(fichiers["bloc-7038.json"].toString("utf8"));
    const entete = bloc.result ?? bloc;
    expect(hex(R.racineTransactions([lue.interieure]))).to.equal(entete.transactionsRoot);
    expect(hex(R.racineTransactions(txs))).to.not.equal(entete.transactionsRoot);
  });

  it("composant d'ancrage : verifierCapture réussit CP-1 à CP-6 et rend la transaction intérieure avec la signature de son enveloppe", function () {
    const v = R.verifierCapture({ fichiers: lecteurDe(fichiers), index, jeux: validateurs, bftChainId: "noortrace-2124-dev" });
    expect(v.premierEchec, JSON.stringify(v.premierEchec)).to.equal(null);
    expect(hex(keccak256(v.certificat.txsRaw[0]))).to.equal(index.transaction_hash);
    expect(v.certificat.signaturesPq[0].length).to.equal(3309);
  });

  it("vérificateur de référence (scripts/lib/conventions-registre.mjs) : CP-4 réussit ; transactionInterieure rend une transaction nue telle quelle et refuse une enveloppe mal formée", function () {
    const noms = ["instance-registre-v0", "inscription-client-v0", "operations-registre-v0", "registre-v0", "validateurs-v0", "ancres-confiance-v0", "politique-approbation-v0"];
    const schemas = C.registreSchemasCt4(noms.map((n) => lireJson(`spec/schemas/${n}.schema.json`)));
    const r = C.verifierCapture({ index, lireFichier: (n) => fichiers[n] ?? null, validators: validateurs, bft_chain_id: "noortrace-2124-dev", schemas });
    expect(r.checks.filter((x) => x.status !== "reussi"), JSON.stringify(r.checks)).to.deep.equal([]);
    const enveloppe = Buffer.from(corps().txsRaw[0], "base64");
    const dedans = C.transactionInterieure(enveloppe);
    expect(C.hex(C.keccak(dedans))).to.equal(index.transaction_hash);
    expect(C.transactionInterieure(dedans)).to.equal(dedans);
    expect(() => C.transactionInterieure(enveloppe.subarray(0, enveloppe.length - 1))).to.throw();
    expect(() => C.transactionInterieure(Buffer.from([0x4e, 0xc0]))).to.throw(/deux chaînes/);
    expect(() => C.transactionInterieure(Buffer.concat([Buffer.from([0x4e]), rlp([dedans, Buffer.alloc(3308)])]))).to.throw(/3308 octets/);
    expect(() => C.transactionInterieure(Buffer.concat([Buffer.from([0x4e]), rlp([enveloppe, Buffer.alloc(3309)])]))).to.throw(/elle-même enveloppée/);
  });

  it("transactionsInterieuresPq : une enveloppe illisible dans la liste rend null (CP-4 échoue alors, « enveloppe post-quantique illisible »)", function () {
    const enveloppe = Uint8Array.from(Buffer.from(corps().txsRaw[0], "base64"));
    expect(R.transactionsInterieuresPq([enveloppe]).signatures[0].length).to.equal(3309);
    expect(R.transactionsInterieuresPq([enveloppe.subarray(0, enveloppe.length - 1)])).to.equal(null);
    expect(R.transactionsInterieuresPq([Uint8Array.of(0x02, 0x01)])).to.deep.equal({ interieures: [Uint8Array.of(0x02, 0x01)], signatures: [null] });
  });
});

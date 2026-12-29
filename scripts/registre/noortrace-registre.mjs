#!/usr/bin/env node
// Outil de référence du registre (spec/CT-4-registre.md, sections 7 à 9) :
// inscription d'un client, inscription et révocation d'une clé
// d'enregistreur, ancre et clôture d'une période, administration du jeu,
// réassignation, approvisionnement, capture des transactions, export et
// vérification des parties du dossier, publication du jeu de validateurs.
//
//   node scripts/registre/noortrace-registre.mjs <commande> [options]
//
// Node.js et ethers, sans Hardhat à l'exécution : les ABI sont lues dans
// hh-artifacts/ (npm run compile). L'outil réutilise scripts/lib/ et ne
// modifie ni scripts/deploy/ ni scripts/e2e/. Tout ce qui se calcule hors
// chaîne vient de scripts/lib/conventions-registre.mjs (section 6) ; les
// lectures d'état (eth_call) ne sont pas des preuves (CT-6 §11.1).
//
// Sortie standard : un seul objet JSON conforme à
// operations-registre-v0.schema.json#/$defs/sortie (EX-7.4) ; les messages
// d'avancement vont sur la sortie d'erreur. Codes : 0 reussi ou deja_fait ;
// 1 refuse ou echoue ; 2 inutilisable ; 3 incertain.
//
// Options communes (EX-7.1) : --instance <manifeste d'instance>, --rpc
// <url>[,<url>…] (points de validateurs), --jeton <env:VAR | fichier:chemin>
// (jeton Bearer du nœud, EX-10.3), --captures <répertoire>, --delai
// <secondes>, --dossier <dossier d'inscription>. --sans-capture n'est admis
// que pour l'identifiant EVM 31337 (réseau Hardhat des tests, EX-A.6).
//
// Règles de la revue de sécurité interne de l'étape 8 :
// - administrer-jeu et approvisionner exigent --confirmation <fichier>, la
//   confirmation hors bande du client (EX-8.21), consignée comme la demande
//   écrite d'EX-8.10 : son SHA-256 est outputs.confirmation_sha256, refus
//   usage sans elle (TA-73) ;
// - une URL --rpc qui porte des identifiants ou une chaîne de requête est
//   refusée (usage) et aucune URL n'entre dans un message ou une sortie
//   autrement que par urlSansSecret (CT-4 EX-7.1) ; une réponse JSON-RPC est bornée
//   à REPONSE_RPC_MAX octets, aucune redirection n'est suivie et son id est
//   comparé à celui de la requête ;
// - la capture (9.4) n'écrit rien avant CP-2 à CP-6 : l'en-tête, chaque reçu
//   et le certificat sont contrôlés en forme (hauteur, hachages 0x + 64
//   chiffres hexadécimaux, transactionHash du reçu égal à l'élément de
//   transactions) et gardés en mémoire ; les noms de fichiers sont dérivés de
//   valeurs validées ; un fichier présent qui ne passe pas ces contrôles est
//   mis de côté (ecarte-<instant>-<nom>) et redemandé au nœud ; une commande
//   qui échoue ne laisse aucun fichier nouveau (EX-9.3) ;
// - tout index, reçu ou envoi relu dans --captures est validé contre son
//   schéma et son nom de CP-6 ; condense cloture ne tient l'ancre pour capturée
//   que si son index passe CP-2 à CP-6 contre le jeu du manifeste (CT-4 EX-8.4) ;
// - inscrire-client recalcule la provision depuis fees du manifeste et le
//   budget du dossier, exige funding.funder = trésorerie et applique
//   fees.max_daily_budget_gas (OP-4 : provision_excessive, compte_inattendu),
//   --preparer aussi ; condense cloture et clore contrôlent l'URI
//   contre le slug et les noms de journaux du dossier (--dossier) et refusent
//   une URI non vide sans dossier (EX-6.8) ; reassigner exige du
//   nouveau jeu le code déployé de l'artefact CuratorSet (CT-4 EX-8.21).
//
// Les états d'une étape du dossier (EX-7.16) suivent l'envoi pas à pas :
// envoyee dès l'envoi écrit, incluse dès le reçu, capturee après CP-6, echec
// sur un status 0x0 ou une relecture contredite ; une étape envoyee ou
// incluse se reprend par la capture de sa transaction, jamais par un renvoi.
// approvisionner n'admet que les destinataires d'EX-8.20 (--dossier,
// --demande, --org-id, comptes du manifeste) ; reassigner exige la demande
// écrite du client (--demande, EX-8.10) ; condense cloture exige l'ancre
// capturée dans --captures et écrit expires_at (EX-8.4, EX-8.19).
//
// paquet-client produire écrit le paquet client de 7.13 (EX-7.18 à
// EX-7.20) depuis un dossier fini et ses captures, cherche avant la remise
// la valeur de chaque secret désigné (EX-7.21) et se contrôle comme le
// client (EX-7.22) ; paquet-client controler est le contrôle du client à la
// réception (EX-7.22), et, avec des références de secrets, celui d'EX-7.21.

import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { HDNodeWallet, Interface, SigningKey, computeAddress, getAddress } from "ethers";
import * as C from "../lib/conventions-registre.mjs";
import { chargerJeuValidateurs, hachageJeuValidateurs } from "../lib/certificat-commit.mjs";
import { cleEd25519DepuisGraine, construireManifeste, egalJSON, hachageManifeste, sha256, signerManifeste, validerSchema } from "../lib/journal.mjs";
import { verifierControle8 } from "../lib/registre.mjs";
import { lireJeu } from "../lib/approbation.mjs";
import * as PQ from "../lib/enveloppe-pq.mjs";

const RACINE = fileURLToPath(new URL("../../", import.meta.url));
const MNEMONIQUE_TEST = "test test test test test test test test test test test junk";
const RPC_DEFAUT = "http://127.0.0.1:8645";
/** Ports JSON-RPC des quatre validateurs du réseau de développement (chain/scripts/dev-net.sh:40). */
const PORTS_DEV = { 8645: "v1", 8646: "v2", 8647: "v3", 8648: "v4" };
// « paquet-client » (7.13, révision 0.6) n'est pas encore dans l'énumération
// command de operations-registre-v0#/$defs/sortie : CT-4 §13 demande de l'y
// ajouter (ajout compatible), ce que fait l'assemblage de la spécification.
const COMMANDES = ["etat", "cles-essai", "inscrire-client", "approvisionner", "condense", "signer", "inscrire-cle", "revoquer-cle", "manifeste-essai", "ancrer", "clore", "administrer-jeu", "reassigner", "capturer", "exporter", "verifier", "publier-jeu", "paquet-client"];

/** Codes d'erreur qui rendent `inutilisable` (code 2) : rien n'est affirmé (EX-7.4). */
const INUTILISABLE = new Set(["usage", "entree_illisible", "instance_illisible", "noeud_injoignable"]);

// ---------------------------------------------------------------------------
// Erreurs et sortie
// ---------------------------------------------------------------------------

/** Arrêt d'une commande : code d'erreur de 7.11, vérification en cause, résultat. */
class Arret extends Error {
  constructor(code, check, message, { result = null, outputs = null } = {}) {
    super(message);
    this.code = code;
    this.check = check;
    this.result = result ?? (INUTILISABLE.has(code) ? "inutilisable" : "refuse");
    this.outputs = outputs;
  }
}

const CODE_DE_SORTIE = { reussi: 0, deja_fait: 0, refuse: 1, echoue: 1, inutilisable: 2, incertain: 3 };

/** Contexte d'une commande : vérifications OP- et CP- accumulées, journal d'avancement. */
class Contexte {
  constructor(commande, options, flux) {
    this.commande = commande;
    this.options = options;
    this.flux = flux;
    this.checks = [];
  }
  log(message) {
    this.flux.stderr.write(`noortrace-registre ${this.commande} : ${message}\n`);
  }
  /** Note une vérification (le même identifiant n'est noté qu'une fois, la dernière issue gagne). */
  noter(id, status, detail = "") {
    const i = this.checks.findIndex((c) => c.id === id);
    const c = { id, status, detail: String(detail).slice(0, 1024) };
    if (i === -1) this.checks.push(c);
    else this.checks[i] = c;
  }
  /** Exécute une vérification : réussie si `f` rend sans lever ; un Arret la marque en échec. */
  async op(id, f) {
    try {
      const r = await f();
      this.noter(id, "reussi", "");
      return r;
    } catch (err) {
      if (err instanceof Arret) {
        this.noter(id, "echoue", err.message);
        if (!err.check) err.check = id;
      }
      throw err;
    }
  }
}

function sortie(commande, result, checks, error, outputs) {
  return { version: 0, command: COMMANDES.includes(commande) ? commande : "etat", result, exit_code: CODE_DE_SORTIE[result], checks: checks.slice(0, 32), error, outputs: outputs ?? {} };
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/** Options booléennes (sans valeur). */
const DRAPEAUX = new Set(["preparer", "sans-capture", "renvoyer", "remplacer", "force", "changement-administrateur"]);
/** Options répétables. */
const REPETABLES = new Set(["cle-enregistreur"]);
/** Options répétables de paquet-client (7.13) : clés de chaîne, graines et administrateurs de l'annuaire. */
const REPETABLES_PAQUET = new Set(["cle-chaine", "graine", "administrateur-annuaire"]);

function analyserOptions(argv, repetables = REPETABLES) {
  const positionnels = [];
  const options = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) {
      positionnels.push(a);
      continue;
    }
    const eq = a.indexOf("=");
    const nom = eq === -1 ? a.slice(2) : a.slice(2, eq);
    let valeur;
    if (DRAPEAUX.has(nom)) valeur = true;
    else if (eq !== -1) valeur = a.slice(eq + 1);
    else {
      valeur = argv[++i];
      if (valeur === undefined) throw new Arret("usage", null, `--${nom} attend une valeur`);
    }
    if (repetables.has(nom)) (options[nom] ??= []).push(valeur);
    else options[nom] = valeur;
  }
  return { positionnels, options };
}

function exigerOption(options, nom) {
  if (options[nom] === undefined || options[nom] === true || options[nom] === "") throw new Arret("usage", null, `--${nom} est obligatoire pour cette commande`);
  return options[nom];
}

// ---------------------------------------------------------------------------
// Fichiers
// ---------------------------------------------------------------------------

function lireOctets(fichier, code = "entree_illisible") {
  try {
    return fs.readFileSync(fichier);
  } catch (err) {
    throw new Arret(code, null, `${fichier} illisible : ${err.code ?? err.message}`);
  }
}

function lireJSONFichier(fichier, code = "entree_illisible") {
  const b = lireOctets(fichier, code);
  try {
    return JSON.parse(b.toString("utf8"));
  } catch (err) {
    throw new Arret(code, null, `${fichier} : JSON illisible (${err.message})`);
  }
}

function texteJSON(v) {
  return JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x), 2) + "\n";
}

/** Écrit un fichier et le synchronise sur le disque (CP-6). */
function ecrireSynchronise(fichier, contenu, { mode = 0o644 } = {}) {
  fs.mkdirSync(path.dirname(fichier), { recursive: true });
  const fd = fs.openSync(fichier, "wx", mode);
  try {
    fs.writeSync(fd, typeof contenu === "string" ? Buffer.from(contenu, "utf8") : contenu);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    const d = fs.openSync(path.dirname(fichier), "r");
    fs.fsyncSync(d);
    fs.closeSync(d);
  } catch {
    // un système de fichiers qui ne synchronise pas les répertoires
  }
}

/** Remplace un fichier par écriture d'un temporaire puis renommage (l'état de reprise, 7.6). */
function remplacerFichier(fichier, contenu) {
  const tmp = `${fichier}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, contenu);
  const fd = fs.openSync(tmp, "r");
  fs.fsyncSync(fd);
  fs.closeSync(fd);
  fs.renameSync(tmp, fichier);
}

function maintenant() {
  return new Date().toISOString();
}

// ---------------------------------------------------------------------------
// Schémas et ABI
// ---------------------------------------------------------------------------

let SCHEMAS = null;
function schemas() {
  if (SCHEMAS) return SCHEMAS;
  const rep = path.join(RACINE, "spec", "schemas");
  // Les six derniers servent le paquet client (7.13) : paquet-client-v0 se charge avec
  // configuration-approbation-v0 et ses références, et politique-approbation-v0 porte
  // la forme de jeu-approbateurs.json.
  const docs = ["instance-registre-v0", "inscription-client-v0", "operations-registre-v0", "registre-v0", "validateurs-v0", "ancres-confiance-v0", "paquet-client-v0", "configuration-approbation-v0", "annuaire-approbateurs-v0", "evenement-v0", "ticket-v0", "politique-approbation-v0"].map((n) => JSON.parse(fs.readFileSync(path.join(rep, `${n}.schema.json`), "utf8")));
  SCHEMAS = C.registreSchemasCt4(docs);
  return SCHEMAS;
}

function conforme(valeur, id, fragment = "") {
  return validerSchema(valeur, schemas()[id], { registre: schemas(), fragment });
}

const ARTEFACTS = {};
function artefact(nom) {
  if (ARTEFACTS[nom]) return ARTEFACTS[nom];
  const f = path.join(RACINE, "hh-artifacts", "contracts", `${nom}.sol`, `${nom}.json`);
  if (!fs.existsSync(f)) throw new Arret("entree_illisible", null, `artefact absent : ${f} (lancer d'abord npm run compile)`);
  const a = JSON.parse(fs.readFileSync(f, "utf8"));
  ARTEFACTS[nom] = { abi: a.abi, bytecode: a.bytecode, deployedBytecode: a.deployedBytecode ?? null, iface: new Interface(a.abi) };
  return ARTEFACTS[nom];
}

// ---------------------------------------------------------------------------
// Instance (EX-7.1, EX-7.2)
// ---------------------------------------------------------------------------

/**
 * Instance en vigueur : le manifeste de --instance (schéma, adresses
 * CREATE(deployer, nonce), valset_hash recalculé), ou, sans manifeste, le
 * réseau de développement décrit par deployments/noorcore.json,
 * chain/config/alloc-dev.json et chain/runtime/validators.json (EX-7.2).
 */
function chargerInstance(options) {
  if (options.instance) {
    const octetsManifeste = lireOctets(options.instance, "instance_illisible");
    let m;
    try {
      m = JSON.parse(octetsManifeste.toString("utf8"));
    } catch (err) {
      throw new Arret("instance_illisible", null, `manifeste illisible : ${err.message}`);
    }
    const e = conforme(m, C.ID_SCHEMA_INSTANCE);
    if (e.length) throw new Arret("instance_illisible", null, `manifeste non conforme à instance-registre-v0 : ${e.slice(0, 3).map((x) => `${x.chemin} : ${x.message}`).join(" ; ")}`);
    for (const c of m.contracts) {
      if (C.adresseCreation(c.deployer, c.nonce) !== c.address) throw new Arret("instance_illisible", null, `${c.name} : adresse différente de CREATE(deployer, nonce) (RG-19)`);
    }
    for (const j of m.validator_sets) {
      let h;
      try {
        h = chargerJeuValidateurs({ validators: j.validators }).hachage;
      } catch (err) {
        throw new Arret("instance_illisible", null, `jeu de validateurs inexploitable : ${err.message}`);
      }
      if (h !== j.valset_hash) throw new Arret("instance_illisible", null, `valset_hash ${j.valset_hash} différent du hachage recalculé ${h} (RG-18)`);
    }
    for (const nom of ["AttestationRegistry", "CuratorSetRegistry", "PeriodRegistry", "RecorderRegistry"]) if (!C.contratEnService(m, nom)) throw new Arret("instance_illisible", null, `aucun ${nom} en service`);
    if (m.nature === "production") {
      // EX-4.7 et EX-4.28 : identifiant inscrit, hors de 2121 à 2124 ; preuves de déploiement ; un opérateur par validateur.
      if (m.evm_chain_id_registration.status !== "inscrit") throw new Arret("instance_illisible", null, "instance de production : evm_chain_id_registration.status doit valoir inscrit (EX-4.28)");
      if (m.evm_chain_id >= 2121 && m.evm_chain_id <= 2124) throw new Arret("instance_illisible", null, `instance de production : l'identifiant EVM ${m.evm_chain_id} est réservé à NOORCHAIN ou au développement (EX-4.7)`);
      for (const c of m.contracts) if (c.block_hash === null || c.evidence === null) throw new Arret("instance_illisible", null, `instance de production : ${c.name} sans block_hash ou sans evidence (EX-4.28)`);
      for (const j of m.validator_sets) if (j.operators.length !== j.validators.length) throw new Arret("instance_illisible", null, "instance de production : un opérateur par validateur (EX-4.28)");
    }
    return { manifeste: m, manifest_sha256: sha256(octetsManifeste), defaut: false };
  }
  // Réseau de développement sans manifeste (EX-7.2, EX-4.26).
  const repDeploiements = process.env.NOORTRACE_DEPLOYMENTS_DIR || path.join(RACINE, "deployments");
  const fDep = path.join(repDeploiements, "noorcore.json");
  const dep = lireJSONFichier(fDep, "instance_illisible");
  if (String(dep.chainId) !== String(C.RESEAU_DEVELOPPEMENT.evm_chain_id)) throw new Arret("reseau_non_developpement", null, `${fDep} ne décrit pas la chaîne 2124`);
  const fGenese = path.join(RACINE, "chain", "config", "alloc-dev.json");
  const genese = lireOctets(fGenese, "instance_illisible");
  const fVal = process.env.NOORTRACE_VALIDATORS_FILE || path.join(RACINE, "chain", "runtime", "validators.json");
  const val = lireJSONFichier(fVal, "instance_illisible");
  const deployeur = C.adresseMinuscule(dep.deployeur);
  const contrat = (nom) => {
    const e = dep.contrats?.[nom];
    if (!e?.adresse) throw new Arret("instance_illisible", null, `${fDep} : ${nom} absent`);
    return { name: nom, address: C.adresseMinuscule(e.adresse), deployer: deployeur, nonce: null, constructor_args: [], transaction_hash: String(e.tx).toLowerCase(), block_number: e.bloc, block_hash: null, evidence: null, to_height: null };
  };
  const jeu = { from_height: 1, to_height: null, validators: val.validators.map((v) => ({ id: v.id, pubKeyHex: v.pubKeyHex, ...(v.pqPubKeyHex ? { pqPubKeyHex: v.pqPubKeyHex } : {}) })), source: "chain/runtime/validators.json du réseau de développement", valset_hash: hachageJeuValidateurs(val), operators: [] };
  const g = JSON.parse(genese.toString("utf8"));
  const m = {
    version: 0,
    revision: 0,
    nature: "developpement",
    bft_chain_id: C.RESEAU_DEVELOPPEMENT.bft_chain_id,
    evm_chain_id: C.RESEAU_DEVELOPPEMENT.evm_chain_id,
    genesis: { file: "chain/config/alloc-dev.json", sha256: sha256(genese), rules_line: C.ligneRegles(g), alloc_total_wei: g.alloc.reduce((s, a) => s + BigInt(a.balanceWei), 0n).toString() },
    validator_sets: [jeu],
    fees: { ...C.FRAIS_DEFAUT },
    contracts: ["AttestationRegistry", "CuratorSetRegistry", "PeriodRegistry", "RecorderRegistry"].map(contrat),
    accounts: ["tresorerie", "deployeur", "administrateur_registre", "relayeur"].map((role) => ({ role, address: deployeur, from_height: 0, to_height: null })),
  };
  return { manifeste: m, manifest_sha256: null, defaut: true };
}

/** Réseau de développement au sens d'EX-7.2 et EX-7.3 : nature developpement, identifiant 2124 (ou 31337, réseau Hardhat des tests). */
function estDeveloppement(instance) {
  const m = instance.manifeste;
  return m.nature === "developpement" && [C.RESEAU_DEVELOPPEMENT.evm_chain_id, C.RESEAU_ESSAI.evm_chain_id].includes(m.evm_chain_id);
}

function adressesContrats(m) {
  const a = (n) => C.contratEnService(m, n).address;
  return { curator_set_registry: a("CuratorSetRegistry"), recorder_registry: a("RecorderRegistry"), period_registry: a("PeriodRegistry"), attestation_registry: a("AttestationRegistry") };
}

// ---------------------------------------------------------------------------
// Clés (EX-7.3)
// ---------------------------------------------------------------------------

/**
 * Résout une référence de clé secp256k1 : fichier:<chemin> (32 octets en
 * hexadécimal, fichier lisible de son seul propriétaire), env:<VARIABLE>,
 * hardhat:<i> (réseau de développement seulement). Rend une SigningKey.
 */
function cleSecp(reference, instance, { nom = "clé" } = {}) {
  if (typeof reference !== "string") throw new Arret("usage", null, `${nom} : référence attendue (fichier:, env:, hardhat:)`);
  const [type, ...reste] = reference.split(":");
  const valeur = reste.join(":");
  let hexa;
  if (type === "fichier") {
    let st;
    try {
      st = fs.statSync(valeur);
    } catch (err) {
      throw new Arret("entree_illisible", null, `${nom} : ${valeur} illisible (${err.code})`);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Arret("entree_illisible", null, `${nom} : ${valeur} lisible par d'autres que son propriétaire (mode ${(st.mode & 0o777).toString(8)}) ; chmod 600`);
    hexa = fs.readFileSync(valeur, "utf8").trim();
  } else if (type === "env") {
    hexa = process.env[valeur];
    if (!hexa) throw new Arret("entree_illisible", null, `${nom} : variable ${valeur} absente`);
    hexa = hexa.trim();
  } else if (type === "hardhat") {
    if (instance && !estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, `${nom} : hardhat: n'est admis que sur le réseau de développement (EX-7.3)`);
    if (!/^(0|[1-9][0-9]?)$/.test(valeur)) throw new Arret("usage", null, `${nom} : hardhat:<i> attend un indice`);
    hexa = HDNodeWallet.fromPhrase(MNEMONIQUE_TEST, undefined, `m/44'/60'/0'/0/${valeur}`).privateKey;
  } else throw new Arret("usage", null, `${nom} : référence ${type}: inconnue (fichier:, env:, hardhat:)`);
  if (!hexa.startsWith("0x")) hexa = "0x" + hexa;
  if (!/^0x[0-9a-fA-F]{64}$/.test(hexa)) throw new Arret("entree_illisible", null, `${nom} : clé secp256k1 de 32 octets en hexadécimal attendue`);
  return new SigningKey(hexa.toLowerCase());
}

/** Graine Ed25519 graine:<chemin> (réseau de développement seulement). */
function graineEd25519(reference, instance) {
  return cleEd25519DepuisGraine(graineBrute(reference, instance));
}

/** Valeur 0x… de la graine désignée par graine:<chemin> (réseau de développement seulement). */
function graineBrute(reference, instance) {
  if (typeof reference !== "string" || !reference.startsWith("graine:")) throw new Arret("usage", null, "--graine attend graine:<chemin>");
  if (!estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, "graine: n'est admis que sur le réseau de développement (EX-7.3)");
  const f = reference.slice("graine:".length);
  const st = fs.statSync(f, { throwIfNoEntry: false });
  if (!st) throw new Arret("entree_illisible", null, `${f} absent`);
  if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Arret("entree_illisible", null, `${f} lisible par d'autres que son propriétaire ; chmod 600`);
  let g = fs.readFileSync(f, "utf8").trim();
  if (!g.startsWith("0x")) g = "0x" + g;
  if (!/^0x[0-9a-fA-F]{64}$/.test(g)) throw new Arret("entree_illisible", null, `${f} : graine de 32 octets attendue`);
  return g.toLowerCase();
}

const adresseCle = (k) => computeAddress(k.publicKey).toLowerCase();

/** Comptes de l'exploitant (EX-7.3) : --exploitant (développement) ou un drapeau par rôle. */
function comptesExploitant(options, instance, roles) {
  const out = {};
  const drapeau = { deployeur: "deployeur", administrateur_registre: "administrateur", tresorerie: "tresorerie", relayeur: "relayeur" };
  for (const role of roles) {
    const ref = options[drapeau[role]] ?? options.exploitant;
    if (!ref) throw new Arret("usage", null, `--${drapeau[role]} (ou --exploitant sur le réseau de développement) est obligatoire`);
    if (options.exploitant && !options[drapeau[role]] && !estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, "--exploitant n'est admis que sur le réseau de développement (EX-7.3)");
    out[role] = cleSecp(ref, instance, { nom: `--${drapeau[role]}` });
  }
  return out;
}

// ---------------------------------------------------------------------------
// JSON-RPC
// ---------------------------------------------------------------------------

class ErreurRPC extends Error {
  constructor(code, message, url) {
    super(message);
    this.codeRPC = code;
    this.url = url;
  }
}

/** Jeton Bearer du nœud (EX-10.3), posé par --jeton pour la commande en cours ; jamais journalisé ni écrit. */
let JETON_BEARER = null;

/** --jeton env:<VARIABLE> ou fichier:<chemin> (EX-7.1) ; toute autre forme est refusée (jamais en clair). */
function jetonDe(options) {
  const ref = options.jeton;
  if (ref === undefined) return null;
  if (typeof ref !== "string" || !/^(env|fichier):./.test(ref)) throw new Arret("usage", null, "--jeton attend env:<VARIABLE> ou fichier:<chemin>, jamais le jeton en clair");
  const [type, ...reste] = ref.split(":");
  const valeur = reste.join(":");
  let jeton;
  if (type === "env") jeton = process.env[valeur];
  else {
    let st;
    try {
      st = fs.statSync(valeur);
    } catch (err) {
      throw new Arret("entree_illisible", null, `--jeton : ${valeur} illisible (${err.code})`);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Arret("entree_illisible", null, `--jeton : ${valeur} lisible par d'autres que son propriétaire ; chmod 600`);
    jeton = fs.readFileSync(valeur, "utf8");
  }
  jeton = String(jeton ?? "").trim();
  if (!jeton) throw new Arret("entree_illisible", null, `--jeton : ${type === "env" ? `variable ${valeur} absente` : "fichier vide"}`);
  return jeton;
}

/** Borne d'une réponse JSON-RPC (un certificat de bloc plein tient sous 2 Mio, chain/docker/README.md ; les 64 reçus d'un bloc plein sous quelques centaines de Kio). */
const REPONSE_RPC_MAX = 32 * 1024 * 1024;
let ID_RPC = 0;

/**
 * Appel JSON-RPC brut : octets exacts de la réponse et valeur analysée. La
 * réponse est bornée à REPONSE_RPC_MAX octets (lecture arrêtée au-delà),
 * aucune redirection n'est suivie, et son `id` doit être celui de la requête ;
 * aucun message ne porte l'URL autrement que par urlSansSecret
 * (CT-4 EX-7.1).
 */
async function rpcBrut(url, method, params) {
  const id = ++ID_RPC;
  const corps = JSON.stringify({ jsonrpc: "2.0", id, method, params });
  const vue = urlSansSecret(url);
  let reponse;
  try {
    const headers = { "Content-Type": "application/json" };
    if (JETON_BEARER) headers.Authorization = `Bearer ${JETON_BEARER}`;
    reponse = await fetch(url, { method: "POST", headers, body: corps, redirect: "error", signal: AbortSignal.timeout(15000) });
  } catch (err) {
    throw new ErreurRPC(null, `${vue} injoignable (${err.cause?.code ?? err.name})`, url);
  }
  const annonce = Number(reponse.headers.get("content-length"));
  if (Number.isFinite(annonce) && annonce > REPONSE_RPC_MAX) throw new ErreurRPC(null, `${vue} : réponse de ${annonce} octets, au-delà de ${REPONSE_RPC_MAX}`, url);
  const morceaux = [];
  let total = 0;
  try {
    for await (const m of reponse.body ?? []) {
      total += m.length;
      if (total > REPONSE_RPC_MAX) throw new ErreurRPC(null, `${vue} : réponse au-delà de ${REPONSE_RPC_MAX} octets, lecture arrêtée`, url);
      morceaux.push(Buffer.from(m));
    }
  } catch (err) {
    if (err instanceof ErreurRPC) throw err;
    throw new ErreurRPC(null, `${vue} : lecture de la réponse interrompue (${err.cause?.code ?? err.name})`, url);
  }
  const octets = Buffer.concat(morceaux);
  let valeur;
  try {
    valeur = JSON.parse(octets.toString("utf8"));
  } catch {
    throw new ErreurRPC(null, `${vue} : réponse non JSON (HTTP ${reponse.status})`, url);
  }
  if (!valeur || typeof valeur !== "object" || Array.isArray(valeur)) throw new ErreurRPC(null, `${vue} : réponse qui n'est pas un objet JSON-RPC`, url);
  if (valeur.id !== id) throw new ErreurRPC(null, `${vue} : identifiant de réponse ${JSON.stringify(valeur.id ?? null).slice(0, 40)} au lieu de ${id}`, url);
  return { octets, valeur };
}

/** Client des points --rpc : lectures au premier qui répond, soumission à chacun (EX-8.15). */
class Client {
  constructor(urls) {
    this.urls = urls;
  }
  async appel(method, params, { url = null } = {}) {
    const liste = url ? [url] : this.urls;
    let derniere = null;
    for (const u of liste) {
      let r;
      try {
        r = await rpcBrut(u, method, params);
      } catch (err) {
        derniere = err;
        continue;
      }
      if (r.valeur.error) throw new ErreurRPC(r.valeur.error.code, String(r.valeur.error.message ?? JSON.stringify(r.valeur.error)).slice(0, 512), u);
      return r.valeur.result;
    }
    throw new Arret("noeud_injoignable", "OP-2", derniere?.message ?? "aucun point --rpc ne répond");
  }
  async vue(adresse, nomContrat, fonction, args = [], bloc = "latest") {
    const iface = artefact(nomContrat).iface;
    const data = iface.encodeFunctionData(fonction, args);
    let brut;
    try {
      brut = await this.appel("eth_call", [{ to: adresse, data }, bloc]);
    } catch (err) {
      if (err instanceof ErreurRPC) throw new Arret("transaction_annulee", null, `eth_call ${fonction} : ${err.message}`);
      throw err;
    }
    // Une adresse sans code rend 0x : jamais une erreur interne (7.11, code_absent).
    if (!brut || brut === "0x") throw new Arret("code_absent", null, `eth_call ${nomContrat}.${fonction} sur ${adresse} : aucune donnée rendue (aucun code à cette adresse ?)`);
    let r;
    try {
      r = iface.decodeFunctionResult(fonction, brut);
    } catch (err) {
      throw new Arret("code_absent", null, `eth_call ${nomContrat}.${fonction} sur ${adresse} : réponse indécodable (${err.shortMessage ?? err.message})`);
    }
    return r.length === 1 ? r[0] : r;
  }
}

// ---------------------------------------------------------------------------
// OP-1, OP-2 : instance et nœuds validateurs (EX-4.9)
// ---------------------------------------------------------------------------

async function verifierInstanceEnLigne(ctx, instance, client, { sansCapture }) {
  const m = instance.manifeste;
  const tete = { hauteur: null, hachage: null };
  await ctx.op("OP-2", async () => {
    for (const url of client.urls) {
      // EX-7.1 : en production, http:// seulement vers la boucle locale (tunnel ou mandataire local, EX-10.8).
      if (m.nature === "production") {
        let u;
        try {
          u = new URL(url);
        } catch {
          throw new Arret("noeud_injoignable", "OP-2", `${urlSansSecret(url)} : URL invalide`);
        }
        if (u.protocol === "http:" && !["127.0.0.1", "localhost", "[::1]", "::1"].includes(u.hostname)) throw new Arret("noeud_injoignable", "OP-2", `${urlSansSecret(url)} : http:// vers un hôte non local n'est pas admis sur une instance de production (EX-7.1, EX-10.3)`);
      }
      try {
        await rpcBrut(url, "eth_chainId", []);
      } catch (err) {
        throw new Arret("noeud_injoignable", "OP-2", err.message);
      }
    }
  });
  await ctx.op("OP-1", async () => {
    for (const url of client.urls) {
      const id = BigInt(await client.appel("eth_chainId", [], { url }));
      if (id !== BigInt(m.evm_chain_id)) {
        if (instance.defaut) throw new Arret("reseau_non_developpement", "OP-1", `${urlSansSecret(url)} sert l'identifiant EVM ${id}, pas 2124 : sans --instance, l'outil n'admet que le réseau de développement (EX-7.2)`);
        throw new Arret("chaine_differente", "OP-1", `${urlSansSecret(url)} sert l'identifiant EVM ${id}, pas ${m.evm_chain_id}`);
      }
    }
    if (sansCapture && m.evm_chain_id !== C.RESEAU_ESSAI.evm_chain_id) throw new Arret("usage", "OP-1", "--sans-capture n'est admis que pour l'identifiant EVM 31337 (EX-A.6)");
    tete.hauteur = BigInt(await client.appel("eth_blockNumber", []));
    if (!sansCapture) {
      let cert;
      try {
        cert = await certificatAvecReessais(client, "latest", client.urls[0], ctx);
      } catch (err) {
        if (err instanceof Arret) err.check = "OP-1";
        throw err;
      }
      const jeu = C.jeuEnVigueur(m);
      if (cert.valeur.chainId !== m.bft_chain_id) throw new Arret("chaine_differente", "OP-1", `certificat de la tête : chainId ${cert.valeur.chainId} au lieu de ${m.bft_chain_id}`);
      if (String(cert.valeur.valsetHash).toLowerCase() !== jeu.valset_hash) throw new Arret("jeu_validateurs_different", "OP-1", `certificat de la tête : valsetHash ${cert.valeur.valsetHash} au lieu de ${jeu.valset_hash} (réseau recréé ?)`);
    }
    for (const c of m.contracts.filter((x) => x.to_height === null)) {
      const code = await client.appel("eth_getCode", [c.address, "latest"]);
      if (!code || code === "0x") throw new Arret("code_absent", "OP-1", `aucun code à l'adresse de ${c.name} (${c.address})`);
    }
    const att = C.contratEnService(m, "AttestationRegistry");
    if (att.block_hash) {
      const b = await client.appel("eth_getBlockByNumber", [C.quantiteRPC(att.block_number), false]);
      if (!b || String(b.hash).toLowerCase() !== att.block_hash) throw new Arret("chaine_differente", "OP-1", `bloc de déploiement d'AttestationRegistry ${att.block_number} de hachage ${b?.hash} au lieu de ${att.block_hash}`);
    }
    const b = await client.appel("eth_getBlockByNumber", [C.quantiteRPC(tete.hauteur), false]);
    tete.hachage = String(b.hash).toLowerCase();
  });
  if (!sansCapture) {
    await ctx.op("OP-2", async () => {
      for (const url of client.urls) {
        let st;
        try {
          st = await client.appel("noor_txindexStatus", [], { url });
        } catch (err) {
          throw new Arret("noeud_suiveur", "OP-2", `${urlSansSecret(url)} : noor_txindexStatus en erreur (${err.message})`);
        }
        const h = BigInt(st?.last_indexed_height ?? 0);
        if (h === 0n || h < tete.hauteur) throw new Arret("noeud_suiveur", "OP-2", `${urlSansSecret(url)} : last_indexed_height ${h} (tête ${tete.hauteur}) : point d'un suiveur, interroger un validateur (10.3)`);
      }
    });
  }
  return tete;
}

/**
 * noor_getCommitCertificate avec la conduite de 9.3 ; rend { octets, valeur,
 * essais }. Un certificat indisponible, élagué ou un nœud injoignable rendent
 * `incertain` (code 3) : une transaction peut être partie et sa capture n'est
 * pas faite ; seuls un appel mal formé et un binaire sans correctif rendent
 * `inutilisable` (7.11).
 */
async function certificatAvecReessais(client, parametre, url, ctx, { hauteur = null } = {}) {
  let essais = 0;
  const vue = urlSansSecret(url);
  const incertain = { result: "incertain" };
  const tete = async () => BigInt(await client.appel("eth_blockNumber", [], { url }));
  for (;;) {
    essais++;
    let r;
    try {
      r = await rpcBrut(url, "noor_getCommitCertificate", [parametre]);
    } catch (err) {
      throw new Arret("noeud_injoignable", "CP-1", err.message, incertain);
    }
    if (r.valeur.result) return { octets: r.octets, valeur: r.valeur.result, essais };
    const e = r.valeur.error ?? {};
    const msg = String(e.message ?? "");
    if (e.code === -32601) throw new Arret("entree_illisible", "CP-4", `${vue} ne sert pas noor_getCommitCertificate (binaire sans correctif, 4.7)`, { result: "inutilisable" });
    if (e.code === -32602) throw new Arret("usage", "CP-4", `appel mal formé : ${msg}`);
    if (/leader unreachable/.test(msg)) throw new Arret("noeud_suiveur", "CP-1", `${vue} : point d'un suiveur sans meneur`, incertain);
    if (/not yet persisted/.test(msg)) {
      // 9.3 : réessai toutes les 50 ms, au plus 100 fois et jusqu'à ce que la tête dépasse le bloc.
      const depassee = hauteur !== null && (await tete()) > BigInt(hauteur);
      if (essais < 100 && !depassee) {
        await new Promise((res) => setTimeout(res, 50));
        continue;
      }
      throw new Arret("certificat_indisponible", "CP-4", `${vue} : ${msg} (${essais} essai(s)${depassee ? ", tête au-delà du bloc" : ""})`, incertain);
    }
    if (/prun|retention/i.test(msg) && !/inside the retention window/.test(msg)) throw new Arret("certificat_elague", "CP-4", `${vue} : ${msg}`, incertain);
    if (/unknown block/.test(msg) && hauteur !== null) {
      // 9.3 : relire la tête ; si elle dépasse la hauteur, certificat_indisponible sans réessai ; sinon le bloc n'est pas encore là.
      const h = await tete();
      if (h < BigInt(hauteur) && essais < 100) {
        await new Promise((res) => setTimeout(res, 50));
        continue;
      }
      throw new Arret("certificat_indisponible", "CP-4", `${vue} : ${msg} (tête ${h}, hauteur ${hauteur})`, incertain);
    }
    throw new Arret("certificat_indisponible", "CP-4", `${vue} : ${msg || "certificat absent"}`, incertain);
  }
}

// ---------------------------------------------------------------------------
// Capture (9.4)
// ---------------------------------------------------------------------------

function nomValidateur(url, instance) {
  if (!instance.defaut) return null;
  try {
    const u = new URL(url);
    return (["127.0.0.1", "localhost"].includes(u.hostname) && PORTS_DEV[u.port]) || null;
  } catch {
    return null;
  }
}

/** URL d'un point RPC telle qu'elle peut être écrite : sans identifiants ni chaîne de requête ; une URL illisible n'est jamais recopiée (CT-4 EX-7.1). */
function urlSansSecret(url) {
  try {
    const u = new URL(url);
    u.username = "";
    u.password = "";
    u.search = "";
    return u.toString().replace(/\/$/, "");
  } catch {
    return "<URL illisible>";
  }
}

/** Hachage de 32 octets en hexadécimal : élément de `transactions`, `hash`, `transactionHash`, `blockHash`. */
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
/** Borne du nombre d'éléments de `transactions` lus dans un en-tête (CT-4 EX-4.14 : 64 par bloc sur l'instance ; borne large). */
const TRANSACTIONS_MAX = 4096;

/** Motif pour lequel une réponse `eth_getBlockByNumber` n'est pas un en-tête de la hauteur `h`, ou null (CP-6). */
function motifFormeBloc(bloc, h) {
  if (!bloc || typeof bloc !== "object" || Array.isArray(bloc)) return "en-tête absent ou qui n'est pas un objet";
  if (typeof bloc.number !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(bloc.number)) return "number qui n'est pas une quantité hexadécimale";
  if (BigInt(bloc.number) !== BigInt(h)) return `number ${bloc.number} au lieu de la hauteur ${h}`;
  if (typeof bloc.hash !== "string" || !HEX32.test(bloc.hash)) return "hash qui n'est pas 0x suivi de 64 chiffres hexadécimaux";
  if (!Array.isArray(bloc.transactions)) return "transactions n'est pas une liste";
  if (bloc.transactions.length > TRANSACTIONS_MAX) return `${bloc.transactions.length} éléments dans transactions (plus de ${TRANSACTIONS_MAX})`;
  for (const [i, x] of bloc.transactions.entries()) {
    const v = typeof x === "string" ? x : x && typeof x === "object" ? x.hash : null;
    if (typeof v !== "string" || !HEX32.test(v)) return `transactions[${i}] n'est pas 0x suivi de 64 chiffres hexadécimaux`;
  }
  return null;
}

/** Motif pour lequel une réponse `eth_getTransactionReceipt` n'est pas le reçu de `t` au bloc `h`, ou null (CP-3 : la correspondance se lit dans le reçu). */
function motifFormeRecu(recu, t, h) {
  if (!recu || typeof recu !== "object" || Array.isArray(recu)) return "reçu absent ou qui n'est pas un objet";
  if (typeof recu.transactionHash !== "string" || recu.transactionHash.toLowerCase() !== t) return `transactionHash ${JSON.stringify(recu.transactionHash ?? null).slice(0, 80)} au lieu de ${t}`;
  if (typeof recu.blockHash !== "string" || !HEX32.test(recu.blockHash)) return "blockHash qui n'est pas 0x suivi de 64 chiffres hexadécimaux";
  if (typeof recu.blockNumber !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(recu.blockNumber) || BigInt(recu.blockNumber) !== BigInt(h)) return `blockNumber ${JSON.stringify(recu.blockNumber ?? null).slice(0, 40)} au lieu de la hauteur ${h}`;
  if (!Array.isArray(recu.logs)) return "logs n'est pas une liste";
  return null;
}

/** Hachage (en minuscules) d'un élément de `transactions` déjà passé par motifFormeBloc. */
const hachageElement = (x) => (typeof x === "string" ? x : x.hash).toLowerCase();

/**
 * Capture une transaction incluse : CP-1 (point de validateur), en-tête,
 * reçus de toutes les transactions du bloc, certificat ; CP-2 à CP-6 ; index
 * écrit et synchronisé. Rien n'est écrit avant que CP-2 à CP-6 aient réussi :
 * les réponses sont contrôlées en forme (motifFormeBloc, motifFormeRecu) et
 * gardées en mémoire, les noms de fichiers dérivent de valeurs validées. Un
 * fichier déjà présent est repris s'il passe ces contrôles et CP-2 à CP-6
 * (EX-9.3) ; sinon il est mis de côté (ecarte-<instant>-<nom>) et la réponse
 * est redemandée au nœud ; une commande qui échoue ne laisse aucun fichier
 * nouveau. Rend { nom, index, marge }.
 */
async function capturerTransaction(ctx, { instance, client, repertoire, role, transactionHash, contrat, logIndex, sending, hauteur }) {
  const m = instance.manifeste;
  const h = Number(hauteur);
  const incertain = { result: "incertain" };
  fs.mkdirSync(repertoire, { recursive: true });
  // CP-1 : premier point --rpc qui est un validateur de l'instance.
  let url = null;
  await ctx.op("CP-1", async () => {
    let raison = null;
    for (const u of client.urls) {
      const vue = urlSansSecret(u);
      try {
        const id = BigInt(await client.appel("eth_chainId", [], { url: u }));
        if (id !== BigInt(m.evm_chain_id)) {
          raison = new Arret("chaine_differente", "CP-1", `${vue} : identifiant EVM ${id}`, incertain);
          continue;
        }
        const st = await client.appel("noor_txindexStatus", [], { url: u });
        if (!(BigInt(st?.last_indexed_height ?? 0) >= BigInt(h) && BigInt(st?.last_indexed_height ?? 0) > 0n)) {
          raison = new Arret("noeud_suiveur", "CP-1", `${vue} : last_indexed_height ${st?.last_indexed_height} < ${h}`, incertain);
          continue;
        }
        url = u;
        return;
      } catch (err) {
        raison = err instanceof Arret ? err : new Arret("noeud_suiveur", "CP-1", `${vue} : ${err.message}`, incertain);
        if (raison.result === "refuse") raison.result = "incertain";
      }
    }
    throw raison ?? new Arret("noeud_injoignable", "CP-1", "aucun point --rpc", incertain);
  });
  const vueUrl = urlSansSecret(url);
  // Noms de CP-6 seulement : un seul composant, dérivé de valeurs validées.
  const fichier = (nom) => {
    if (typeof nom !== "string" || path.basename(nom) !== nom || !/^[a-z]+-[0-9a-z]+(-[0-9a-z_]+)*\.json$/.test(nom)) throw new Arret("capture_incomplete", "CP-6", `nom de fichier hors de la convention de CP-6 : ${JSON.stringify(String(nom).slice(0, 80))}`, incertain);
    return path.join(repertoire, nom);
  };
  /** Réponses retenues : nom → { octets, source } ; `source` dit si les octets viennent d'un fichier présent ou du nœud. */
  const contenus = new Map();
  const lireFichier = (nom) => contenus.get(nom)?.octets ?? null;
  const analyser = (b) => {
    try {
      return JSON.parse(b.toString("utf8"));
    } catch {
      return undefined;
    }
  };
  /** Un fichier présent qui ne passe pas les contrôles est mis de côté, jamais relu ni réécrit (EX-9.3, S-4). */
  const ecarter = (nom, motif) => {
    const vers = path.join(repertoire, `ecarte-${maintenant().replace(/[-:.]/g, "")}-${nom}`);
    fs.renameSync(fichier(nom), vers);
    contenus.delete(nom);
    ctx.log(`avertissement : ${nom} présent dans ${repertoire} mais refusé (${motif}) : mis de côté sous ${path.basename(vers)} et redemandé au nœud (EX-9.3)`);
  };
  /**
   * Réponse brute du nom `nom` : le fichier présent s'il est une réponse JSON-RPC
   * complète dont `result` passe `motifForme`, sinon la réponse du nœud, elle
   * aussi contrôlée ; rien n'est écrit. Rend `result`.
   */
  const obtenir = async (nom, check, demander, motifForme, absent) => {
    const f = fichier(nom);
    if (fs.existsSync(f)) {
      const b = fs.readFileSync(f);
      const v = analyser(b);
      const motif = v === undefined ? "JSON illisible" : !v || typeof v !== "object" || v.result === undefined ? "réponse sans result" : motifForme(v.result);
      if (motif === null) {
        contenus.set(nom, { octets: b, source: "fichier" });
        return v.result;
      }
      ecarter(nom, motif);
    }
    const r = await demander();
    if (r.valeur.result === null || r.valeur.result === undefined) throw new Arret("capture_incomplete", check, absent, incertain);
    const motif = motifForme(r.valeur.result);
    if (motif) throw new Arret("capture_incomplete", check, `${nom} : réponse de ${vueUrl} hors de forme (${motif}) ; rien n'est écrit`, incertain);
    contenus.set(nom, { octets: r.octets, source: "noeud" });
    return r.valeur.result;
  };
  const q = C.quantiteRPC(h);
  const nomBloc = `bloc-${h}.json`;
  const nomCert = `certificat-${h}.json`;
  let essais = 1;
  /** En-tête, reçus, certificat, index et CP-2 à CP-6 sur les réponses en mémoire. */
  const collecter = async () => {
    contenus.clear();
    essais = 1;
    const bloc = await obtenir(nomBloc, "CP-2", () => rpcBrut(url, "eth_getBlockByNumber", [q, false]), (v) => motifFormeBloc(v, h), `bloc ${h} introuvable chez ${vueUrl}`);
    const hachages = bloc.transactions.map(hachageElement);
    const recus = [];
    for (const tx of hachages) {
      const nom = `recu-${tx}.json`;
      await obtenir(nom, "CP-3", () => rpcBrut(url, "eth_getTransactionReceipt", [tx]), (v) => motifFormeRecu(v, tx, h), `reçu de ${tx} introuvable chez ${vueUrl}`);
      recus.push({ name: nom, sha256: sha256(contenus.get(nom).octets) });
    }
    await obtenir(
      nomCert,
      "CP-4",
      async () => {
        let dernier = null;
        for (const u of [url, ...client.urls.filter((x) => x !== url)]) {
          try {
            const c = await certificatAvecReessais(client, q, u, ctx, { hauteur: h });
            essais = c.essais;
            return { octets: c.octets, valeur: { result: c.valeur } };
          } catch (err) {
            dernier = err;
            if (err instanceof Arret && ["certificat_elague", "entree_illisible", "usage"].includes(err.code)) break;
          }
        }
        throw dernier;
      },
      (v) => (v && typeof v === "object" && !Array.isArray(v) ? null : "certificat qui n'est pas un objet"),
      `certificat du bloc ${h} absent`,
    );
    const transactionIndex = hachages.indexOf(transactionHash.toLowerCase());
    if (transactionIndex === -1) throw new Arret("capture_incomplete", "CP-3", `transaction ${transactionHash} absente du bloc ${h}`, incertain);
    const jeu = C.jeuPourHauteur(m, h);
    if (!jeu) throw new Arret("certificat_invalide", "CP-4", `aucun jeu du manifeste ne couvre la hauteur ${h}`, incertain);
    const index = {
      version: 0,
      role,
      evm_chain_id: m.evm_chain_id,
      bft_chain_id: m.bft_chain_id,
      contract: contrat ? contrat.toLowerCase() : null,
      transaction_hash: transactionHash.toLowerCase(),
      block_number: h,
      block_hash: String(bloc.hash).toLowerCase(),
      transaction_index: transactionIndex,
      log_index: logIndex,
      files: { block: { name: nomBloc, sha256: sha256(contenus.get(nomBloc).octets) }, receipts: recus, certificate: { name: nomCert, sha256: sha256(contenus.get(nomCert).octets) } },
      node: { rpc: vueUrl, validator_id: nomValidateur(url, instance) },
      validator_set_hash: jeu.valset_hash,
      captured_at: maintenant(),
      attempts: Math.min(essais, 1000),
      checks: ["CP-1", "CP-2", "CP-3", "CP-4", "CP-5", "CP-6"].map((id) => ({ id, status: "reussi", detail: "" })),
      sending,
    };
    const nomIdx = C.nomIndex(h, transactionIndex, role);
    if (fs.existsSync(fichier(nomIdx))) {
      const existant = analyser(fs.readFileSync(fichier(nomIdx)));
      if (existant && typeof existant === "object") {
        if (typeof existant.captured_at === "string") index.captured_at = existant.captured_at;
        if (Number.isInteger(existant.attempts)) index.attempts = existant.attempts;
        index.sending = existant.sending ?? sending;
      }
    }
    let v;
    try {
      v = C.verifierCapture({ index, lireFichier, validators: { validators: jeu.validators }, bft_chain_id: m.bft_chain_id, schemas: schemas() });
    } catch (err) {
      // Une réponse hostile qui fait lever la vérification est un échec de capture, jamais une erreur interne (CT-4 §9.4).
      v = { checks: [{ check: "CP-2", code: "capture_incomplete", status: "echoue", detail: `vérification impossible sur les réponses reçues : ${String(err?.message ?? err).slice(0, 300)}` }], contexte: {} };
    }
    return { index, nomIdx, v };
  };
  let r;
  for (let passe = 1; ; passe++) {
    let enEchec = null;
    try {
      r = await collecter();
      enEchec = r.v.checks.find((x) => x.status !== "reussi") ?? null;
      if (!enEchec) break;
    } catch (err) {
      // Un en-tête présent peut nommer d'autres transactions que le bloc réel : le reçu redemandé échoue en forme (CP-3) ; même remède.
      if (!(err instanceof Arret) || err.code !== "capture_incomplete") throw err;
      enEchec = { check: err.check, code: err.code, detail: err.message, arret: err };
    }
    const relus = [...contenus].filter(([, c]) => c.source === "fichier").map(([nom]) => nom);
    if (passe === 1 && relus.length) {
      // Un fichier présent peut être faux ou tronqué (EX-9.3) : chaque fichier relu est mis de côté, tout est redemandé au nœud.
      for (const nom of relus) ecarter(nom, `${enEchec.check} : ${String(enEchec.detail).slice(0, 200)}`);
      continue;
    }
    if (enEchec.arret) throw enEchec.arret;
    for (const x of r.v.checks) ctx.noter(x.check, x.status, x.status === "reussi" ? "" : x.detail);
    throw new Arret(enEchec.code, enEchec.check, enEchec.detail, incertain);
  }
  const { index, nomIdx, v } = r;
  for (const x of v.checks) ctx.noter(x.check, x.status, "");
  // EX-9.6 : marge de rétention.
  const retention = v.contexte?.certificat?.retention?.heights ?? null;
  let marge = null;
  if (retention) {
    const tete = BigInt(await client.appel("eth_blockNumber", [], { url }));
    marge = { retention_heights: retention, margin_heights: Number(BigInt(h) + BigInt(retention) - tete), alert: BigInt(h) + BigInt(retention) - tete < BigInt(retention) / 10n };
    if (marge.alert) ctx.log(`alerte : marge de rétention de ${marge.margin_heights} hauteurs, sous 10 % de la fenêtre (EX-9.6)`);
  }
  // CP-6 : écriture des réponses venues du nœud, telles que reçues, puis de l'index ; un fichier présent n'est jamais réécrit.
  for (const [nom, c] of contenus) {
    if (c.source !== "noeud") continue;
    const f = fichier(nom);
    if (fs.existsSync(f)) {
      if (!fs.readFileSync(f).equals(c.octets)) throw new Arret("capture_incomplete", "CP-6", `${nom} écrit entre-temps dans ${repertoire} avec d'autres octets`, incertain);
      continue;
    }
    ecrireSynchronise(f, c.octets);
  }
  if (!fs.existsSync(fichier(nomIdx))) ecrireSynchronise(fichier(nomIdx), texteJSON(index));
  return { nom: nomIdx, index, marge };
}

// ---------------------------------------------------------------------------
// Envoi d'une transaction (EX-7.5, 8.6)
// ---------------------------------------------------------------------------

/** Issue connue d'un envoi (fichier issue-<hachage>.json, #/$defs/issue), ou null. */
function lireIssue(repertoire, transactionHash) {
  const f = path.join(repertoire, `issue-${transactionHash}.json`);
  if (!fs.existsSync(f)) return null;
  try {
    return JSON.parse(fs.readFileSync(f, "utf8"));
  } catch {
    return null;
  }
}

/**
 * Un envoi est sans issue connue quand il n'a pas de fichier d'issue, ou quand
 * son issue est `remplacee` et que son remplaçant n'a pas lui-même d'issue
 * d'inclusion ou de mise à l'écart (EX-8.16, chaîne replaced_by suivie).
 */
function envoiSansIssue(repertoire, transactionHash, profondeur = 0) {
  const issue = lireIssue(repertoire, transactionHash);
  if (!issue) return true;
  if (issue.state === "remplacee" && issue.replaced_by && profondeur < 32) return envoiSansIssue(repertoire, issue.replaced_by, profondeur + 1);
  return false;
}

/**
 * Un envoi relu dans le répertoire des captures : JSON conforme à
 * #/$defs/envoi, sinon null (avertissement sur `ctx`) ; aucune relecture ne
 * lève (CT-4 EX-8.4).
 */
function envoiLu(f, ctx = null) {
  let e;
  try {
    e = JSON.parse(fs.readFileSync(f, "utf8"));
  } catch (err) {
    ctx?.log(`avertissement : ${path.basename(f)} illisible (${err.message}), écarté`);
    return null;
  }
  const err = conforme(e, C.ID_SCHEMA_OPERATIONS, "#/$defs/envoi");
  if (err.length) {
    ctx?.log(`avertissement : ${path.basename(f)} non conforme à #/$defs/envoi (${err[0].chemin} : ${err[0].message}), écarté`);
    return null;
  }
  return e;
}

/** Envois d'un expéditeur sans issue connue dans le répertoire des captures (OP-3, EX-8.14) ; `sauf` : hachage non compté (l'envoi qu'un remplacement remplace). Un envoi illisible rend `entree_illisible` : rien n'est envoyé tant qu'il est là. */
function envoisEnAttente(repertoire, from, { sauf = null } = {}) {
  if (!repertoire || !fs.existsSync(repertoire)) return [];
  const out = [];
  for (const f of fs.readdirSync(repertoire).filter((x) => /^envoi-0x[0-9a-f]{64}\.json$/.test(x)).sort()) {
    const e = envoiLu(path.join(repertoire, f));
    if (!e) throw new Arret("entree_illisible", "OP-3", `${f} dans ${repertoire} est illisible ou non conforme à #/$defs/envoi : le corriger ou le retirer avant tout envoi (8.6)`);
    if (e.from === from && e.transaction_hash !== sauf && envoiSansIssue(repertoire, e.transaction_hash)) out.push(f);
  }
  return out;
}

/**
 * Plancher du nonce d'EX-8.14 (complément du 2026-11-17) : n + 1, où n est le plus grand nonce des envois de `from`
 * dont l'inclusion est écrite dans le répertoire des captures (issue portant `block_number`, quel que soit son
 * `status` ; ou original `remplacee` que l'issue `ecartee` de son remplaçant désigne par `replaces`, EX-8.16) ; null
 * sans tel envoi.
 */
function plancherNonce(repertoire, from) {
  if (!repertoire || !fs.existsSync(repertoire)) return null;
  let n = null;
  for (const f of fs.readdirSync(repertoire).filter((x) => /^envoi-0x[0-9a-f]{64}\.json$/.test(x))) {
    const e = envoiLu(path.join(repertoire, f));
    if (!e || e.from !== from) continue;
    const issue = lireIssue(repertoire, e.transaction_hash);
    let inclus = Number.isSafeInteger(issue?.block_number) && issue.block_number >= 0;
    if (!inclus && issue?.state === "remplacee" && typeof issue.replaced_by === "string") {
      const r = lireIssue(repertoire, issue.replaced_by);
      inclus = r?.state === "ecartee" && r.replaces === e.transaction_hash;
    }
    if (inclus && (n === null || BigInt(e.nonce) > n)) n = BigInt(e.nonce);
  }
  return n === null ? null : n + 1n;
}

/**
 * Valeur des points d'EX-8.14 : `eth_getTransactionCount(from, "latest")` lu sur chaque point de `--rpc`, puis
 * recoupé (`C.recouperNonce`) : un seul point, sa valeur ; plusieurs, la plus grande valeur rendue par au moins deux
 * points, et rien n'est signé si les points diffèrent de plus de 1 (`nonce_incoherent`, transitoire). Aucun point ne
 * répond : `noeud_injoignable`, comme une lecture ; aucune valeur lisible : l'erreur JSON-RPC du premier point qui en
 * rend une.
 */
async function nonceDesPoints(client, from) {
  const reponses = await Promise.all(client.urls.map(async (u) => {
    try {
      const r = await rpcBrut(u, "eth_getTransactionCount", [from, "latest"]);
      if (r.valeur.error) return { erreur: new ErreurRPC(r.valeur.error.code, String(r.valeur.error.message ?? JSON.stringify(r.valeur.error)).slice(0, 512), u) };
      const v = r.valeur.result;
      if (typeof v !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(v)) return { erreur: new ErreurRPC(null, `${urlSansSecret(u)} : eth_getTransactionCount illisible`, u) };
      return { valeur: BigInt(v) };
    } catch (err) {
      if (!(err instanceof ErreurRPC)) throw err;
      return { panne: err };
    }
  }));
  const valeurs = reponses.filter((r) => "valeur" in r).map((r) => r.valeur);
  if (valeurs.length === 0) {
    const e = reponses.find((r) => r.erreur);
    if (e) throw e.erreur;
    throw new Arret("noeud_injoignable", "OP-2", reponses.at(-1)?.panne?.message ?? "aucun point --rpc ne répond");
  }
  const r = C.recouperNonce(valeurs, client.urls.length);
  if (r.incoherent) throw new Arret("nonce_incoherent", null, `eth_getTransactionCount pour ${from} : ${r.incoherent} ; transitoire, relancer quand les points concordent (EX-8.14)`);
  return r.nonce;
}

/**
 * Nonce à signer d'EX-8.14 : la valeur des points (`nonceDesPoints`), portée au plancher des inclusions écrites
 * (complément du 2026-11-17). Un reçu lu sur un point peut précéder l'application de son bloc par les autres : relu
 * sur des points en retard d'un bloc, le nonce serait celui qui vient d'être consommé. Le plancher vaut au plus la
 * valeur des points + 1 ; au-delà, rien n'est signé (`nonce_incoherent`, transitoire).
 */
const PLANCHERS_LIAISON = new WeakMap(); // client → Map(adresse → nonce de la liaison incluse + 1)
async function nonceASigner(client, from, repertoire) {
  const lu = await nonceDesPoints(client, from);
  // La liaison post-quantique consomme un nonce sans écrire d'inclusion : son plancher s'ajoute à celui du répertoire.
  const ecrit = plancherNonce(repertoire, from);
  const liaison = PLANCHERS_LIAISON.get(client)?.get(from.toLowerCase()) ?? null;
  const plancher = liaison !== null && (ecrit === null || liaison > ecrit) ? liaison : ecrit;
  if (plancher === null || plancher <= lu) return lu;
  if (plancher > lu + 1n) throw new Arret("nonce_incoherent", null, `eth_getTransactionCount rend ${lu} pour ${from}, en dessous de plus d'une unité du plancher ${plancher} des inclusions écrites dans ${repertoire} : transitoire, relancer quand les points concordent (EX-8.14)`);
  return plancher;
}

let sourceGrainesPq; // undefined : pas encore lue ; null : aucune (signature simple)

/**
 * Graine ML-DSA-65 de la seconde signature des transactions d'un expéditeur
 * (noorchain 2.1 ; CT-4 EX-8.15), ou null : lue du fichier que désigne la
 * variable NOORTRACE_GRAINES_PQ, lisible de son seul propriétaire, de forme
 * `{ "version": 0, "seeds": { "<adresse>": "<64 hexadécimaux>" },
 * "development_label": … }` (scripts/lib/enveloppe-pq.mjs). Variable
 * absente : les transactions partent à signature simple.
 */
function grainePq(instance, adresse) {
  if (sourceGrainesPq === undefined) {
    const f = process.env.NOORTRACE_GRAINES_PQ;
    if (typeof f !== "string" || f.length === 0) sourceGrainesPq = null;
    else {
      const st = fs.statSync(f, { throwIfNoEntry: false });
      if (!st || !st.isFile()) throw new Arret("entree_illisible", null, `NOORTRACE_GRAINES_PQ : ${f} absent`);
      if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Arret("entree_illisible", null, `NOORTRACE_GRAINES_PQ : ${f} lisible par d'autres que son propriétaire ; chmod 600`);
      try {
        sourceGrainesPq = PQ.lireGraines(JSON.parse(fs.readFileSync(f, "utf8")), { developpement: instance.manifeste.nature === "developpement" });
      } catch (err) {
        throw new Arret("entree_illisible", null, `NOORTRACE_GRAINES_PQ : ${err instanceof SyntaxError ? "JSON illisible" : err.message}`);
      }
    }
  }
  return sourceGrainesPq === null ? null : sourceGrainesPq(adresse);
}

/** Octets soumis au nœud : la transaction signée, sous l'enveloppe 0x4E quand l'expéditeur a une graine. */
function octetsSoumis(instance, envoi) {
  const graine = grainePq(instance, envoi.from);
  return graine ? PQ.envelopperTransaction(envoi.raw_transaction, graine) : envoi.raw_transaction;
}

/**
 * Liaison de l'expéditeur au registre natif post-quantique, avant son premier
 * envoi (et avant tout calcul de nonce : la liaison en consomme un). Sans
 * graine : rien. Liaison présente sous la clé de la graine : rien. Sous une
 * autre clé : arrêt `cle_invalide`. Absente : l'appel `bind` part sous
 * enveloppe, son reçu est attendu et la liaison relue.
 */
async function assurerLiaisonPq(ctx, { instance, client, cle, delai }) {
  const from = adresseCle(cle);
  const graine = grainePq(instance, from);
  if (graine === null) return;
  const avant = PQ.etatLiaison(await client.appel("eth_call", [PQ.appelCleLiee(from), "latest"]), graine);
  if (avant === "liee") return;
  if (avant === "autre") throw new Arret("cle_invalide", null, `${from} est lié au registre post-quantique sous une autre clé ML-DSA-65 que celle de sa graine (CT-4 EX-8.15)`);
  const liaison = PQ.appelLiaison({ evmChainId: instance.manifeste.evm_chain_id, adresse: from, clePrivee: cle.privateKey, graine });
  await envoyerLiaisonPq(ctx, { instance, client, cle, graine, pour: from, data: liaison.data, nonce: await nonceDesPoints(client, from), attendu: PQ.condenseCle(graine), delai });
}

/**
 * Envoie un appel `bind` au registre natif sous l'enveloppe de `cle`
 * (expéditeur lié, ou compte qui se lie lui-même), attend son reçu, relit
 * `keyHashOf(pour)` jusqu'à `attendu` et pose le plancher du nonce de
 * l'expéditeur. La liaison n'écrit ni envoi ni capture.
 */
async function envoyerLiaisonPq(ctx, { instance, client, cle, graine, pour, data, nonce, attendu, delai }) {
  const from = adresseCle(cle);
  const m = instance.manifeste;
  const prix = BigInt(m.fees.max_fee_per_gas_wei);
  const signee = C.signerTransaction({ chain_id: m.evm_chain_id, nonce, max_priority_fee_per_gas: prix, max_fee_per_gas: prix, gas_limit: m.fees.gas_limit, to: PQ.REGISTRE_PQ, value: 0n, data }, cle.privateKey);
  const erreurs = [];
  let acceptee = 0;
  for (const url of client.urls) {
    try {
      await client.appel("eth_sendRawTransaction", [PQ.envelopperTransaction(signee.raw_transaction, graine)], { url });
      acceptee++;
    } catch (err) {
      if (err instanceof ErreurRPC && /already known|known transaction/i.test(err.message)) acceptee++;
      else erreurs.push(err.message);
    }
  }
  if (acceptee === 0) throw new Arret("transaction_refusee", null, `liaison post-quantique de ${pour} refusée par tous les points : ${erreurs.join(" ; ")}`, { result: "refuse" });
  const limite = Date.now() + delai * 1000;
  let recu = null;
  while (Date.now() < limite && !recu) {
    try {
      recu = await client.appel("eth_getTransactionReceipt", [signee.transaction_hash]);
    } catch (err) {
      if (!(err instanceof ErreurRPC)) throw err;
    }
    if (!recu) await new Promise((r) => setTimeout(r, 100));
  }
  if (!recu) throw new Arret("recu_absent", null, `liaison post-quantique de ${pour} : aucun reçu pour ${signee.transaction_hash} en ${delai} s ; relancer la commande`, { result: "incertain" });
  // Incluse, la liaison a consommé son nonce : les points en retard d'un bloc rendraient encore ce nonce (EX-8.14).
  if (!PLANCHERS_LIAISON.has(client)) PLANCHERS_LIAISON.set(client, new Map());
  PLANCHERS_LIAISON.get(client).set(from.toLowerCase(), BigInt(nonce) + 1n);
  if (recu.status !== "0x1") throw new Arret("transaction_annulee", null, `liaison post-quantique de ${pour} : transaction ${signee.transaction_hash} annulée`);
  // Le reçu peut venir d'un point en avance sur celui qui sert la lecture.
  while (String(await client.appel("eth_call", [PQ.appelCleLiee(pour), "latest"])).toLowerCase() !== attendu) {
    if (Date.now() >= limite) throw new Arret("recu_absent", null, `liaison post-quantique de ${pour} incluse (${signee.transaction_hash}) mais non relue au registre ; relancer la commande`, { result: "incertain" });
    await new Promise((r) => setTimeout(r, 100));
  }
  ctx.log(`liaison post-quantique de ${pour} incluse (${signee.transaction_hash})`);
}

/**
 * Avant un versement de `cle` vers `vers` sur une chaîne à double signature
 * (complément du 2026-12-29) : le nœud refuse un versement vers un compte
 * sans clé post-quantique inscrite, et un compte sans solde ne peut pas
 * envoyer sa propre liaison. Quand la fiche de la clé porte
 * `chain_key_pq_binding` (données d'appel `bind` signées par les deux clés
 * de la clé de chaîne), elles sont vérifiées hors ligne puis relayées par
 * l'expéditeur du versement ; une clé déjà inscrite sous une autre clé que
 * celle de la fiche arrête la commande (`cle_invalide`). Sans graine pour
 * l'expéditeur (signature simple) ou sans `chain_key_pq_binding` : rien, le
 * nœud décide du versement.
 */
async function relayerLiaisonDestinatairePq(ctx, { instance, client, cle, vers, liaison, repertoire, delai }) {
  const from = adresseCle(cle);
  const graine = grainePq(instance, from);
  if (graine === null || liaison === undefined || liaison === null) return;
  const v = PQ.verifierAppelLiaison({ evmChainId: instance.manifeste.evm_chain_id, adresse: vers, data: liaison });
  if (!v.ok) throw new Arret("cle_invalide", "OP-4", `chain_key_pq_binding de ${vers} : ${v.detail} (CT-4 EX-8.15)`);
  const lue = String(await client.appel("eth_call", [PQ.appelCleLiee(vers), "latest"])).toLowerCase();
  if (lue === v.condense_cle) return;
  if (!/^0x0{64}$/.test(lue)) throw new Arret("cle_invalide", "OP-4", `${vers} est inscrit au registre post-quantique sous une autre clé ML-DSA-65 que celle de sa fiche (chain_key_pq_binding) : aucun versement ne part (CT-4 EX-8.15)`);
  await assurerLiaisonPq(ctx, { instance, client, cle, delai });
  await envoyerLiaisonPq(ctx, { instance, client, cle, graine, pour: vers, data: v.data, nonce: await nonceASigner(client, from, repertoire), attendu: v.condense_cle, delai });
}

/** Écrit issue-<hachage>.json (#/$defs/issue) ; un fichier présent n'est réécrit qu'avec `remplacer`. */
function ecrireIssue(repertoire, transactionHash, issue, { remplacer = false } = {}) {
  const f = path.join(repertoire, `issue-${transactionHash}.json`);
  const doc = { version: 0, transaction_hash: transactionHash, ...issue, recorded_at: maintenant() };
  const e = conforme(doc, C.ID_SCHEMA_OPERATIONS, "#/$defs/issue");
  if (e.length) throw new Error(`issue produite non conforme : ${e[0].chemin} : ${e[0].message}`);
  if (!fs.existsSync(f)) ecrireSynchronise(f, texteJSON(doc));
  else if (remplacer) remplacerFichier(f, texteJSON(doc));
}

/** OP-3 : provision de l'expéditeur (au prix de la transaction à envoyer), provision du destinataire, envois en attente. */
async function verifierExpediteur(ctx, { client, instance, from, value = 0n, repertoire, destinataire = null, provisionDestinataire = null, prix = null, sauf = null }) {
  await ctx.op("OP-3", async () => {
    const fees = instance.manifeste.fees;
    const solde = BigInt(await client.appel("eth_getBalance", [from, "latest"]));
    const besoin = C.coutMaximal(fees, value, prix);
    if (solde < besoin) throw new Arret("solde_insuffisant", "OP-3", `solde de ${from} : ${solde} wei, il faut ${besoin} wei (gas_limit × maxFeePerGas + value, EX-4.18)`);
    if (destinataire && provisionDestinataire !== null) {
      const s = BigInt(await client.appel("eth_getBalance", [destinataire, "latest"]));
      if (s + value > provisionDestinataire) throw new Arret("provision_excessive", "OP-3", `${destinataire} : ${s} + ${value} wei au-delà de sa provision ${provisionDestinataire} wei (EX-4.20)`);
    }
    const attente = envoisEnAttente(repertoire, from, { sauf });
    if (attente.length) throw new Arret("transaction_en_attente", "OP-3", `envoi sans issue de ${from} : ${attente[0]} ; reprendre par capturer --envoi (8.6)`);
  });
}

/**
 * Signe, vérifie (RG-15), écrit l'envoi, soumet à chaque point --rpc, attend
 * le reçu, puis OP-11, la capture (sauf --sans-capture) et OP-12. `appel` :
 * { objet, to, data, value, contrat (pour l'index), role, logIndex,
 * evenement(recu) (OP-11, lève), relecture(bloc) (OP-12, lève), surEnvoi(envoi)
 * (étape envoyee, EX-7.16), surRecu(recu, h) (étape incluse), surEchec(err)
 * (étape echec) }. `remplace` : { prix, hash } de l'envoi remplacé (8.6).
 */
async function envoyer(ctx, { instance, client, cle, appel, repertoire, sansCapture, delai, remplace = null, nonceImpose = null }) {
  const m = instance.manifeste;
  const from = adresseCle(cle);
  // Liaison post-quantique d'abord : elle consomme un nonce. Un nonce imposé suppose l'expéditeur déjà lié.
  await assurerLiaisonPq(ctx, { instance, client, cle, delai });
  const nonce = nonceImpose ?? (await nonceASigner(client, from, repertoire));
  const prix = remplace !== null ? C.fraisRemplacement(remplace.prix) : BigInt(m.fees.max_fee_per_gas_wei);
  const champs = { chain_id: m.evm_chain_id, nonce, max_priority_fee_per_gas: prix, max_fee_per_gas: prix, gas_limit: m.fees.gas_limit, to: appel.objet === "deploiement" ? null : appel.to, value: appel.value ?? 0n, data: appel.data };
  const signee = C.signerTransaction(champs, cle.privateKey);
  const rg15 = C.verifier("RG-15", () => C.verifierTransaction(signee.raw_transaction, { evm_chain_id: m.evm_chain_id, fees: m.fees, objet: appel.objet, to: appel.to, data: appel.data, provision: appel.provision ?? null, remplace: remplace?.prix ?? null, from }));
  if (rg15.status !== "reussi") throw new Arret("transaction_refusee", null, `RG-15 sur les octets signés : ${rg15.detail}`);
  const envoi = {
    from,
    to: champs.to,
    nonce: Number(nonce),
    type: 2,
    max_fee_per_gas: prix.toString(),
    max_priority_fee_per_gas: prix.toString(),
    gas_limit: String(m.fees.gas_limit),
    value: BigInt(champs.value).toString(),
    raw_transaction: signee.raw_transaction,
    transaction_hash: signee.transaction_hash,
    submitted_to: client.urls.map(urlSansSecret),
    submitted_at: maintenant(),
  };
  const fEnvoi = path.join(repertoire, `envoi-${signee.transaction_hash}.json`);
  const e = conforme(envoi, C.ID_SCHEMA_OPERATIONS, "#/$defs/envoi");
  if (e.length) throw new Error(`envoi produit non conforme : ${e[0].chemin} : ${e[0].message}`);
  ecrireSynchronise(fEnvoi, texteJSON(envoi));
  ctx.log(`envoi ${signee.transaction_hash} (nonce ${nonce}) écrit, soumission à ${client.urls.length} point(s)`);
  if (appel.surEnvoi) await appel.surEnvoi(envoi);
  return attendreEtCapturer(ctx, { instance, client, envoi, fEnvoi, appel, repertoire, sansCapture, delai, soumettre: true, remplace });
}

/**
 * Soumission (si demandée), attente du reçu, OP-11, capture et OP-12 d'un
 * envoi écrit. Pour un remplacement (`remplace.hash` : l'original au même
 * nonce), l'issue `remplacee` de l'original n'est écrite qu'après acceptation
 * par au moins un point, et les deux hachages sont sondés jusqu'au reçu de
 * l'un d'eux (EX-8.16).
 */
async function attendreEtCapturer(ctx, { instance, client, envoi, fEnvoi, appel, repertoire, sansCapture, delai, soumettre, remplace = null }) {
  if (soumettre) {
    const erreurs = [];
    let acceptee = 0;
    const soumis = octetsSoumis(instance, envoi);
    for (const url of client.urls) {
      try {
        await client.appel("eth_sendRawTransaction", [soumis], { url });
        acceptee++;
      } catch (err) {
        // « already known » : la copie y est déjà ; « nonce too low » : le nonce est consommé, l'issue se lit dans les reçus (EX-8.16).
        if (err instanceof ErreurRPC && /already known|known transaction|nonce too low/i.test(err.message)) acceptee++;
        else erreurs.push(err.message);
      }
    }
    if (acceptee === 0) {
      fs.renameSync(fEnvoi, path.join(repertoire, `refus-${path.basename(fEnvoi)}`));
      const complement = remplace ? ` ; l'envoi remplacé ${remplace.hash} reste sans issue (OP-3)` : "";
      throw new Arret("transaction_refusee", null, `transaction refusée par tous les points : ${erreurs.join(" ; ")}${complement}`, { result: "refuse" });
    }
    if (remplace) ecrireIssue(repertoire, remplace.hash, { state: "remplacee", replaced_by: envoi.transaction_hash }, { remplacer: true });
  }
  let courant = envoi;
  let fCourant = fEnvoi;
  const limite = Date.now() + delai * 1000;
  let recu = null;
  while (Date.now() < limite) {
    try {
      recu = await client.appel("eth_getTransactionReceipt", [courant.transaction_hash]);
      if (!recu && remplace) {
        // L'original, revenu du journal durable, a pu être inclus : il est capturé et le remplaçant écarté (EX-8.16).
        const r0 = await client.appel("eth_getTransactionReceipt", [remplace.hash]);
        if (r0) {
          const fOriginal = path.join(repertoire, `envoi-${remplace.hash}.json`);
          const original = fs.existsSync(fOriginal) ? envoiLu(fOriginal, ctx) : null;
          ctx.log(`l'envoi remplacé ${remplace.hash} est inclus au bloc ${BigInt(r0.blockNumber)} : le remplaçant ${envoi.transaction_hash} est écarté`);
          ecrireIssue(repertoire, envoi.transaction_hash, { state: "ecartee", replaces: remplace.hash });
          if (original) {
            courant = original;
            fCourant = fOriginal;
            recu = r0;
            ecrireIssue(repertoire, remplace.hash, { block_number: Number(BigInt(r0.blockNumber)), status: r0.status }, { remplacer: true });
          }
        }
      }
    } catch (err) {
      if (!(err instanceof ErreurRPC)) throw err;
    }
    if (recu) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!recu) throw new Arret("recu_absent", null, `aucun reçu pour ${courant.transaction_hash} en ${delai} s ; reprendre par capturer --envoi ${fCourant} (--renvoyer, puis --remplacer, 8.6)`, { result: "incertain", outputs: { envoi: path.basename(fCourant), transaction_hash: courant.transaction_hash } });
  const h = Number(BigInt(recu.blockNumber));
  ecrireIssue(repertoire, courant.transaction_hash, { block_number: h, status: recu.status });
  if (appel.surRecu) await appel.surRecu(recu, h, courant);
  if (!appel.role || (appel.contrat === null && appel.role !== "approvisionnement")) {
    // Reprise d'un envoi (capturer --envoi) : rôle et contrat déduits de la transaction et de son reçu ; --role et --contrat priment (8.6).
    const d = roleDeTransaction(C.decoderTransaction(courant.raw_transaction), recu);
    appel.role ??= d.role;
    appel.contrat ??= d.contrat;
    appel.logIndex = C.EVENEMENT_DU_ROLE[appel.role] ? 0 : null;
  }
  const base = { transaction_hash: courant.transaction_hash, block_number: h, gas_used: Number(BigInt(recu.gasUsed)), cost_wei: (BigInt(recu.gasUsed) * BigInt(courant.max_fee_per_gas)).toString() };
  try {
    await ctx.op("OP-11", async () => {
      if (recu.status !== "0x1") throw new Arret("transaction_annulee", "OP-11", `transaction incluse au bloc ${h} avec status ${recu.status}`, { result: "echoue", outputs: base });
      if (appel.evenement) await appel.evenement(recu);
    });
  } catch (err) {
    if (err instanceof Arret && err.result === "echoue" && appel.surEchec) await appel.surEchec(err, recu, h);
    throw err;
  }
  let capture = null;
  if (!sansCapture) {
    try {
      capture = await capturerTransaction(ctx, { instance, client, repertoire, role: appel.role, transactionHash: courant.transaction_hash, contrat: appel.contrat ?? (recu.contractAddress ? recu.contractAddress.toLowerCase() : null), logIndex: appel.logIndex, sending: courant, hauteur: h });
    } catch (err) {
      if (err instanceof Arret) {
        err.result = err.result === "inutilisable" ? "inutilisable" : "incertain";
        err.outputs = { ...base, envoi: path.basename(fCourant) };
      }
      throw err;
    }
  }
  try {
    await ctx.op("OP-12", async () => {
      if (appel.relecture) await appel.relecture(C.quantiteRPC(h), recu);
    });
  } catch (err) {
    if (err instanceof Arret && err.result === "echoue" && appel.surEchec) await appel.surEchec(err, recu, h);
    throw err;
  }
  return { ...base, recu, capture: capture?.nom ?? null, block_hash: capture?.index.block_hash ?? String(recu.blockHash).toLowerCase(), marge: capture?.marge ?? null };
}

/** Journal d'un reçu émis par `adresse` et décodé par l'ABI de `nomContrat`. */
function journaux(recu, adresse, nomContrat) {
  const iface = artefact(nomContrat).iface;
  return recu.logs
    .filter((j) => j.address.toLowerCase() === adresse.toLowerCase())
    .map((j) => {
      try {
        return iface.parseLog({ topics: j.topics, data: j.data });
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function exigerOP11(condition, message) {
  if (!condition) throw new Arret("transaction_annulee", "OP-11", message, { result: "echoue" });
}

function exigerOP12(condition, message) {
  if (!condition) throw new Arret("transaction_annulee", "OP-12", message, { result: "echoue" });
}

// ---------------------------------------------------------------------------
// Dossier d'inscription
// ---------------------------------------------------------------------------

function lireDossier(fichier) {
  const d = lireJSONFichier(fichier);
  const e = conforme(d, C.ID_SCHEMA_INSCRIPTION);
  if (e.length) throw new Arret("entree_illisible", null, `dossier non conforme à inscription-client-v0 : ${e.slice(0, 3).map((x) => `${x.chemin} : ${x.message}`).join(" ; ")}`);
  return d;
}

function ecrireDossier(fichier, d) {
  const e = conforme(d, C.ID_SCHEMA_INSCRIPTION);
  if (e.length) throw new Error(`dossier produit non conforme : ${e.slice(0, 3).map((x) => `${x.chemin} : ${x.message}`).join(" ; ")}`);
  remplacerFichier(fichier, texteJSON(d));
}

function etape(d, step, subject) {
  return d.steps.find((s) => s.step === step && s.subject === subject) ?? null;
}

function majEtape(e, { state, transaction_hash = null, block_number = null, block_hash = null, capture = null, error = null, contract = undefined }) {
  Object.assign(e, { state, transaction_hash, block_number, block_hash, capture, error, updated_at: maintenant() });
  if (contract !== undefined) e.contract = contract;
}

/** Le dossier désigne-t-il la même instance (EX-4.1) ? */
function verifierDossierInstance(d, instance) {
  const m = instance.manifeste;
  const c = adressesContrats(m);
  if (d.instance.evm_chain_id !== m.evm_chain_id || d.instance.bft_chain_id !== m.bft_chain_id || d.instance.genesis_sha256 !== m.genesis.sha256 || !egalJSON(d.instance.contracts, c)) {
    throw new Arret("chaine_differente", "OP-1", "le dossier désigne une autre instance (bft_chain_id, evm_chain_id, genesis_sha256 ou contrats, EX-4.1)");
  }
}

/** Remplit `result` quand toutes les étapes sont faites et capturées (7.10). */
function completerResultat(d, repertoireCaptures) {
  if (d.result) return;
  if (!d.steps.length || !d.steps.every((s) => s.state === "capturee" || s.state === "faite")) return;
  const ref = (s) => (s && s.transaction_hash && s.capture ? { transaction_hash: s.transaction_hash, block_number: s.block_number, block_hash: s.block_hash, capture: s.capture } : null);
  const jeu = d.steps.find((s) => s.step === "jeu_approbateurs");
  const ass = d.steps.find((s) => s.step === "assignation");
  const lec = d.steps.find((s) => s.step === "lecture_jeu");
  const set = curatorSetDuDossier(d, repertoireCaptures);
  // EX-7.29 (révision 0.7) : un approvisionnement fait sans transaction (solde déjà au moins P_k, EX-7.16) a `funding` nul.
  const sansTransaction = (r) => etape(d, "approvisionnement", r.chain_key)?.state === "faite";
  const recorders = d.recorders.map((r) => ({ key_id: r.key_id, chain_key: r.chain_key, funding: sansTransaction(r) ? null : ref(etape(d, "approvisionnement", r.chain_key)), registration: ref(etape(d, "inscription", r.key_id)) }));
  if (!set || !ref(jeu) || !ref(ass) || recorders.some((r, k) => (!r.funding && !sansTransaction(d.recorders[k])) || !r.registration)) return;
  const fin = [...d.steps].map((s) => s.updated_at).filter(Boolean).sort().pop();
  d.result = {
    curator_set: set,
    set_deployment: ref(jeu),
    assignment: ref(ass),
    approver_set: { source: "registre", chain_id: d.instance.evm_chain_id, registry: d.instance.contracts.curator_set_registry, set, members: null, threshold: null },
    set_read: { height: lec.block_number, block_hash: lec.block_hash, threshold: d.approvers.threshold, size: d.approvers.members.length, members: [...d.approvers.members] },
    recorders,
    completed_at: fin,
  };
}

/** Adresse du CuratorSet de l'organisation : `contract` de l'étape jeu_approbateurs (EX-7.16), sinon l'index de capture de son déploiement. */
function curatorSetDuDossier(d, repertoireCaptures) {
  const s = d.steps.find((x) => x.step === "jeu_approbateurs");
  if (s?.contract) return s.contract;
  if (!s?.capture || !repertoireCaptures) return null;
  if (typeof s.capture !== "string" || path.basename(s.capture) !== s.capture) return null;
  const f = path.join(repertoireCaptures, s.capture);
  if (!fs.existsSync(f)) return null;
  try {
    const idx = JSON.parse(fs.readFileSync(f, "utf8"));
    return typeof idx?.contract === "string" && /^0x[0-9a-f]{40}$/.test(idx.contract) ? idx.contract : null;
  } catch {
    return null;
  }
}

/** Crochets d'une étape du dossier (EX-7.16) : envoyee, incluse (et contract pour le jeu), echec ; le dossier est réécrit à chaque passage. */
function suiviEtape(e, ecrire, { contrat = null, sujet = null } = {}) {
  return {
    surEnvoi: async (envoi) => {
      if (sujet) e.subject = sujet;
      majEtape(e, { state: "envoyee", transaction_hash: envoi.transaction_hash, ...(contrat ? { contract: contrat } : {}) });
      ecrire();
    },
    surRecu: async (recu, h) => {
      majEtape(e, { state: "incluse", transaction_hash: String(recu.transactionHash).toLowerCase(), block_number: h, block_hash: String(recu.blockHash).toLowerCase(), ...(contrat ? { contract: contrat } : {}) });
      ecrire();
    },
    surEchec: async (err, recu, h) => {
      majEtape(e, { state: "echec", transaction_hash: String(recu.transactionHash).toLowerCase(), block_number: h, block_hash: String(recu.blockHash).toLowerCase(), error: { code: err.code, message: String(err.message).slice(0, 1024) }, ...(contrat ? { contract: contrat } : {}) });
      ecrire();
    },
  };
}

/**
 * Reprise d'une étape `envoyee` ou `incluse` (EX-7.16) : le reçu de la
 * transaction connue est relu ; absent, `transaction_en_attente` (capturer
 * --envoi) ; `status` 0x0, `echec` ; sinon l'étape passe par `incluse`, puis,
 * sauf --sans-capture, est capturée et passe à `capturee`. Rend le reçu.
 */
async function reprendreEtape(ctx, e, { instance, client, repertoire, sansCapture, role, contrat, logIndex, ecrire }) {
  const recu = await client.appel("eth_getTransactionReceipt", [e.transaction_hash]).catch(() => null);
  if (!recu) throw new Arret("transaction_en_attente", "OP-3", `étape ${e.step} (${e.subject}) ${e.state} : ${e.transaction_hash} sans reçu ; reprendre par capturer --envoi ${path.join(repertoire, `envoi-${e.transaction_hash}.json`)} --dossier (8.6)`);
  const h = Number(BigInt(recu.blockNumber));
  ecrireIssue(repertoire, e.transaction_hash, { block_number: h, status: recu.status });
  if (recu.status !== "0x1") {
    majEtape(e, { state: "echec", transaction_hash: e.transaction_hash, block_number: h, block_hash: String(recu.blockHash).toLowerCase(), error: { code: "transaction_annulee", message: `transaction incluse au bloc ${h} avec status ${recu.status}` }, contract: e.contract ?? null });
    ecrire();
    throw new Arret("transaction_annulee", "OP-11", `étape ${e.step} : transaction ${e.transaction_hash} incluse au bloc ${h} avec status ${recu.status}`, { result: "echoue" });
  }
  ctx.log(`étape ${e.step} (${e.subject}) ${e.state} : reçu de ${e.transaction_hash} au bloc ${h}, reprise sans renvoi (EX-7.16)`);
  const contratEffectif = contrat ?? (recu.contractAddress ? String(recu.contractAddress).toLowerCase() : null);
  majEtape(e, { state: "incluse", transaction_hash: e.transaction_hash, block_number: h, block_hash: String(recu.blockHash).toLowerCase(), contract: role === "jeu_approbateurs" ? contratEffectif : e.contract ?? null });
  ecrire();
  if (!sansCapture) {
    const cap = await capturerTransaction(ctx, { instance, client, repertoire, role, transactionHash: e.transaction_hash, contrat: contratEffectif, logIndex, sending: lireEnvoi(repertoire, e.transaction_hash), hauteur: h });
    majEtape(e, { state: "capturee", transaction_hash: e.transaction_hash, block_number: h, block_hash: cap.index.block_hash, capture: cap.nom, contract: e.contract ?? null });
    ecrire();
  }
  return recu;
}

/** L'envoi écrit pour un hachage (conforme à #/$defs/envoi), ou null. */
function lireEnvoi(repertoire, transactionHash) {
  if (!HEX32.test(String(transactionHash))) return null;
  const f = path.join(repertoire, `envoi-${String(transactionHash).toLowerCase()}.json`);
  return fs.existsSync(f) ? envoiLu(f) : null;
}

/** Les envois du répertoire des captures qui portent exactement (from, to, data), les plus récents d'abord ; un envoi illisible est écarté. */
function envoisCorrespondants(repertoire, { from, to, data }) {
  if (!repertoire || !fs.existsSync(repertoire)) return [];
  return fs
    .readdirSync(repertoire)
    .filter((f) => /^envoi-0x[0-9a-f]{64}\.json$/.test(f))
    .map((f) => envoiLu(path.join(repertoire, f)))
    .filter(Boolean)
    .filter((e) => e.from === from && (e.to ?? null) === (to ?? null))
    .filter((e) => {
      try {
        return C.decoderTransaction(e.raw_transaction).data === data.toLowerCase();
      } catch {
        return false;
      }
    })
    .sort((a, b) => b.nonce - a.nonce);
}

// ---------------------------------------------------------------------------
// Commandes
// ---------------------------------------------------------------------------

/** Points --rpc : URL http(s) sans identifiants ni chaîne de requête (le jeton du nœud passe par --jeton, EX-7.1, EX-10.3) ; une URL à secret est refusée avant tout appel. */
function urlsRPC(options) {
  const urls = String(options.rpc ?? RPC_DEFAUT)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (!urls.length) throw new Arret("usage", null, "--rpc : au moins une URL");
  for (const u of urls) {
    let x;
    try {
      x = new URL(u);
    } catch {
      throw new Arret("usage", null, "--rpc : URL illisible");
    }
    if (x.protocol !== "http:" && x.protocol !== "https:") throw new Arret("usage", null, `--rpc : schéma ${x.protocol} refusé (http: ou https: seulement)`);
    if (x.username || x.password || x.search) throw new Arret("usage", null, `--rpc : ${urlSansSecret(u)} porte des identifiants ou une chaîne de requête : aucun secret ne passe par l'URL, le jeton du nœud passe par --jeton (EX-7.1, EX-10.3)`);
  }
  return urls;
}

function delaiDe(options) {
  const d = options.delai === undefined ? 120 : Number(options.delai);
  if (!Number.isFinite(d) || d <= 0) throw new Arret("usage", null, "--delai : nombre de secondes positif attendu");
  return d;
}

function capturesDe(options) {
  const r = exigerOption(options, "captures");
  fs.mkdirSync(r, { recursive: true });
  return path.resolve(r);
}

async function preparer(ctx, { avecReseau = true } = {}) {
  const o = ctx.options;
  const instance = chargerInstance(o);
  const client = new Client(urlsRPC(o));
  const sansCapture = o["sans-capture"] === true;
  if (sansCapture && instance.manifeste.evm_chain_id !== C.RESEAU_ESSAI.evm_chain_id) throw new Arret("usage", null, "--sans-capture n'est admis que pour l'identifiant EVM 31337 (EX-A.6)");
  const tete = avecReseau ? await verifierInstanceEnLigne(ctx, instance, client, { sansCapture }) : null;
  return { instance, client, sansCapture, tete, m: instance.manifeste };
}

// --- etat -------------------------------------------------------------------

async function cmdEtat(ctx) {
  const { instance, client, tete, m } = await preparer(ctx);
  const out = {
    evm_chain_id: m.evm_chain_id,
    bft_chain_id: m.bft_chain_id,
    genesis_sha256: m.genesis.sha256,
    manifest_sha256: instance.manifest_sha256,
    height: Number(tete.hauteur),
    block_hash: tete.hachage,
    validator_set_hash: C.jeuEnVigueur(m).valset_hash,
    contracts: adressesContrats(m),
  };
  if (ctx.options.organisation) {
    await ctx.op("OP-4", async () => {
      const v = String(ctx.options.organisation);
      let orgId = v;
      if (!/^0x[0-9a-f]{64}$/.test(v)) {
        const r = C.verifier("RG-1", () => C.orgIdDuSlug(v));
        if (r.status !== "reussi") throw new Arret("jeu_invalide", "OP-4", r.detail);
        orgId = r.valeurs;
      }
      const csr = out.contracts.curator_set_registry;
      const set = String(await client.vue(csr, "CuratorSetRegistry", "curatorSetOf", [orgId])).toLowerCase();
      const org = { org_id: orgId, registered: set !== C.ADRESSE_NULLE, curator_set: set === C.ADRESSE_NULLE ? null : set, threshold: null, size: null, admin: null };
      if (org.registered) {
        org.threshold = Number(await client.vue(set, "CuratorSet", "getThreshold"));
        org.size = Number(await client.vue(set, "CuratorSet", "getCuratorCount"));
        org.admin = String(await client.vue(set, "CuratorSet", "admin")).toLowerCase();
      }
      out.organisation = org;
    });
  }
  return { result: "reussi", outputs: out };
}

// --- cles-essai -------------------------------------------------------------

async function cmdClesEssai(ctx) {
  const o = ctx.options;
  const instance = chargerInstance(o);
  if (!estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, "cles-essai n'est admis que sur le réseau de développement (EX-7.3)");
  const rep = path.resolve(exigerOption(o, "sortie"));
  if (fs.existsSync(rep) && fs.readdirSync(rep).length) throw new Arret("usage", null, `${rep} n'est pas vide`);
  fs.mkdirSync(rep, { recursive: true, mode: 0o700 });
  const keyId = o["key-id"] ?? "rec-essai-01";
  const journal = o.journal ?? "journal-principal";
  const journalId = C.journalIdDuNom(journal);
  const nouvelle = () => "0x" + randomBytes(32).toString("hex");
  const cles = { "admin-jeu": nouvelle(), "approbateur-1": nouvelle(), "approbateur-2": nouvelle(), "approbateur-3": nouvelle(), [`cle-chaine-${keyId}`]: nouvelle() };
  const ecrire = (nom, contenu) => ecrireSynchronise(path.join(rep, nom), contenu, { mode: 0o600 });
  for (const [nom, k] of Object.entries(cles)) ecrire(`${nom}.cle`, k + "\n");
  const graine = nouvelle();
  ecrire(`${keyId}.graine`, graine + "\n");
  const pub = cleEd25519DepuisGraine(graine).clePublique;
  const chainKey = adresseCle(new SigningKey(cles[`cle-chaine-${keyId}`]));
  const cle = { key_id: keyId, journal_id: journalId, algorithm: "ed25519", public_key: pub, custody_class: "D", backend_type: "fichier", created_at: maintenant(), chain_key: chainKey, chain_key_class: "D", origin_proof: null };
  ecrire(`${keyId}.json`, texteJSON(cle));
  const publiques = {
    version: 0,
    description: "Clés d'essai du réseau de développement (CT-4 §7.5) : adresses et clé publique seulement, aucune valeur secrète.",
    journal: { name: journal, journal_id: journalId },
    set_admin: adresseCle(new SigningKey(cles["admin-jeu"])),
    approvers: [1, 2, 3].map((i) => adresseCle(new SigningKey(cles[`approbateur-${i}`]))),
    recorders: [{ key_id: keyId, file: `${keyId}.json`, public_key: pub, chain_key: chainKey }],
  };
  ecrire("cles-essai.json", texteJSON(publiques));
  return { result: "reussi", outputs: { directory: rep, files: fs.readdirSync(rep).sort(), set_admin: publiques.set_admin, approvers: publiques.approvers, chain_key: chainKey, public_key: pub } };
}

// --- inscrire-client --------------------------------------------------------

async function cmdInscrireClient(ctx) {
  return ctx.options.preparer ? inscrireClientPreparer(ctx) : inscrireClientDossier(ctx);
}

async function inscrireClientPreparer(ctx) {
  const o = ctx.options;
  const { instance, client, m } = await preparer(ctx);
  const sortieF = path.resolve(exigerOption(o, "sortie"));
  if (fs.existsSync(sortieF)) throw new Arret("usage", null, `${sortieF} existe déjà`);
  const slug = String(exigerOption(o, "org"));
  const journaux = String(exigerOption(o, "journal")).split(",").map((s) => s.trim()).filter(Boolean);
  const seuil = Number(exigerOption(o, "seuil"));
  let approbateurs;
  let setAdmin;
  let fichiersCles = o["cle-enregistreur"] ?? [];
  if (o["cles-essai"]) {
    if (!estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, "--cles-essai n'est admis que sur le réseau de développement");
    const ce = lireJSONFichier(o["cles-essai"]);
    approbateurs = o.approbateurs ? String(o.approbateurs).split(",") : ce.approvers;
    setAdmin = o["admin-jeu"] ?? ce.set_admin;
    if (!fichiersCles.length) fichiersCles = ce.recorders.map((r) => path.join(path.dirname(o["cles-essai"]), r.file));
  } else {
    approbateurs = String(exigerOption(o, "approbateurs")).split(",");
    setAdmin = exigerOption(o, "admin-jeu");
  }
  const recorders = fichiersCles.map((f) => {
    const c = lireJSONFichier(f);
    const e = conforme(c, C.ID_SCHEMA_INSCRIPTION, "#/$defs/cle_enregistreur");
    if (e.length) throw new Arret("entree_illisible", null, `${f} non conforme à cle_enregistreur : ${e[0].chemin} : ${e[0].message}`);
    return c;
  });
  const budget = o["budget-jour"] === undefined ? C.BUDGET_JOUR_DEFAUT : Number(o["budget-jour"]);
  if (!Number.isSafeInteger(budget) || budget <= 0) throw new Arret("usage", null, "--budget-jour : entier positif attendu");
  plafondBudget(m, budget, "--budget-jour", "OP-4");
  const comptes = comptesExploitant(o, instance, ["tresorerie"]);
  const tresorerie = adresseCle(comptes.tresorerie);
  let membres;
  try {
    membres = approbateurs.map((a) => C.adresseMinuscule(a.trim())).sort();
  } catch (err) {
    throw new Arret("jeu_invalide", "OP-4", err.message);
  }
  const orgId = (() => {
    const r = C.verifier("RG-1", () => C.orgIdDuSlug(slug, { production: m.nature === "production" }));
    if (r.status !== "reussi") throw new Arret("jeu_invalide", "OP-4", r.detail);
    return r.valeurs;
  })();
  const { provision_wei } = C.provision(m.fees, budget);
  const d = {
    version: 0,
    instance: { evm_chain_id: m.evm_chain_id, bft_chain_id: m.bft_chain_id, genesis_sha256: m.genesis.sha256, contracts: adressesContrats(m), manifest_sha256: instance.manifest_sha256, validator_set_hash: C.jeuEnVigueur(m).valset_hash },
    organisation: { slug, org_id: orgId },
    approvers: { members: membres, threshold: seuil, set_admin: String(setAdmin).toLowerCase() },
    journals: journaux.map((n) => {
      const r = C.verifier("RG-2", () => C.journalIdDuNom(n));
      if (r.status !== "reussi") throw new Arret("jeu_invalide", "OP-4", r.detail);
      return { name: n, journal_id: r.valeurs };
    }),
    recorders,
    funding: { funder: tresorerie, daily_budget_gas: budget, amount_wei: provision_wei.toString() },
    steps: [],
    result: null,
    prepared_by: String(o["prepare-par"] ?? "exploitant (noortrace-registre.mjs inscrire-client --preparer)").slice(0, 256),
    prepared_at: maintenant(),
    source: "dossier préparé par scripts/registre/noortrace-registre.mjs (CT-4 §7.5)",
  };
  const vide = (step, subject) => ({ step, subject, state: "a_faire", transaction_hash: null, block_number: null, block_hash: null, capture: null, error: null, updated_at: null });
  d.steps.push(vide("jeu_approbateurs", slug), vide("assignation", slug), vide("lecture_jeu", slug));
  for (const r of recorders) d.steps.push(vide("approvisionnement", r.chain_key));
  for (const r of recorders) d.steps.push(vide("inscription", r.key_id));
  for (const j of d.journals) d.steps.push(vide("premiere_ancre", j.name), vide("premiere_cloture", j.name));
  await ctx.op("OP-4", async () => {
    if (!Number.isInteger(seuil) || seuil < 1 || seuil > membres.length) throw new Arret("jeu_invalide", "OP-4", `seuil ${seuil} hors de [1, ${membres.length}]`);
    const r = C.verifierDossierInscription(d, { schemas: schemas(), nature: m.nature, comptes: m.accounts.map((a) => a.address), ...optionsProvision(m) });
    if (r.status !== "reussi") throw new Arret(r.code === "entree_illisible" ? "jeu_invalide" : r.code, "OP-4", r.detail);
    const deja = await client.vue(adressesContrats(m).curator_set_registry, "CuratorSetRegistry", "isRegistered", [orgId]);
    if (deja) throw new Arret("organisation_existante", "OP-4", `l'organisation ${slug} (${orgId}) a déjà un jeu : un slug n'est attribué qu'une fois (EX-6.3)`);
  });
  await ctx.op("OP-5", async () => {
    const t = C.compteDuRole(m, "tresorerie");
    if (!t || t.address !== tresorerie) throw new Arret("compte_inattendu", "OP-5", `trésorerie ${tresorerie} ≠ compte de rôle tresorerie ${t?.address}`);
    verifierRolesDistincts(m);
  });
  ecrireDossier(sortieF, d);
  return { result: "reussi", outputs: { org_id: orgId, journal_ids: d.journals.map((j) => j.journal_id), amount_wei: provision_wei.toString(), dossier: sortieF } };
}

/**
 * OP-4, provision du dossier (EX-4.19, EX-4.20, EX-8.20) : le dossier n'est
 * authentifié par personne (EX-7.8), la provision versée n'en est donc jamais
 * lue telle quelle : `funding.funder` est le compte de rôle `tresorerie` du
 * manifeste, `daily_budget_gas` ne dépasse pas `fees.max_daily_budget_gas`
 * quand le manifeste le fixe, et `amount_wei` égale la provision recalculée
 * depuis `fees`. Rend P_k (CT-4 OP-4).
 */
function provisionDuDossier(m, d) {
  const t = C.compteDuRole(m, "tresorerie");
  if (!t || t.address !== d.funding.funder) throw new Arret("compte_inattendu", "OP-4", `funding.funder ${d.funding.funder} ≠ compte de rôle tresorerie ${t?.address ?? "absent"} du manifeste (EX-4.19)`);
  const budget = d.funding.daily_budget_gas;
  plafondBudget(m, budget, "funding.daily_budget_gas", "OP-4");
  const { provision_wei } = C.provision(m.fees, budget);
  if (BigInt(d.funding.amount_wei) !== provision_wei) throw new Arret("provision_excessive", "OP-4", `funding.amount_wei ${d.funding.amount_wei} ≠ provision_days × daily_budget_gas + gas_limit = ${provision_wei} wei recalculée depuis fees du manifeste (EX-4.19, EX-4.20)`);
  return provision_wei;
}

/**
 * Options de provision passées à OP-4 de la bibliothèque (`verifierDossierInscription`,
 * part bibliothèque de) : `fees` du manifeste, pour que la
 * provision soit recalculée avec les frais de l'instance et non avec ceux par
 * défaut, et `tresorerie`, le compte de rôle du manifeste ; sans manifeste
 * (réseau de développement, EX-7.2), rien n'est passé et la bibliothèque prend
 * ses valeurs par défaut.
 */
function optionsProvision(m) {
  const o = {};
  if (m?.fees) o.fees = m.fees;
  const t = m?.accounts ? C.compteDuRole(m, "tresorerie") : null;
  if (t?.address) o.tresorerie = t.address;
  return o;
}

/** EX-8.20 : un budget journalier ne dépasse jamais `fees.max_daily_budget_gas` quand le manifeste le fixe (`provision_excessive`). */
function plafondBudget(m, budget, quoi, check) {
  const plafond = m.fees.max_daily_budget_gas ?? null;
  if (plafond !== null && budget > plafond) throw new Arret("provision_excessive", check, `${quoi} ${budget} gaz au-delà du plafond fees.max_daily_budget_gas ${plafond} du manifeste (EX-8.20)`);
}

function verifierRolesDistincts(m) {
  if (m.nature === "developpement") return;
  const actifs = m.accounts.filter((a) => a.to_height === null);
  const vus = new Map();
  for (const a of actifs) {
    if (vus.has(a.address) && vus.get(a.address) !== a.role) throw new Arret("compte_inattendu", "OP-5", `rôles ${vus.get(a.address)} et ${a.role} sous une même adresse hors du réseau de développement (EX-3.1)`);
    vus.set(a.address, a.role);
  }
}

async function inscrireClientDossier(ctx) {
  const o = ctx.options;
  const fDossier = path.resolve(exigerOption(o, "dossier"));
  const d = lireDossier(fDossier);
  const { instance, client, sansCapture, m } = await preparer(ctx);
  verifierDossierInstance(d, instance);
  // OP-4, provision : recalculée depuis le manifeste à chaque passage, jamais lue du dossier.
  let P;
  await ctx.op("OP-4", async () => {
    P = provisionDuDossier(m, d);
  });
  const rep = capturesDe(o);
  const delai = delaiDe(o);
  const comptes = comptesExploitant(o, instance, ["deployeur", "administrateur_registre", "tresorerie"]);
  const csr = adressesContrats(m).curator_set_registry;
  const orgId = d.organisation.org_id;
  const etat = { deja: 0, faits: 0 };
  const ecrire = () => {
    completerResultat(d, sansCapture ? null : rep);
    ecrireDossier(fDossier, d);
  };
  const fait = (e) => e.state === "capturee" || e.state === "faite" || (sansCapture && e.state === "incluse");
  // EX-7.16 : une étape envoyee ou incluse se reprend par la capture de sa transaction, jamais par un renvoi.
  const reprise = async (e, { role, contrat, logIndex }) => {
    if (e.state === "envoyee" || e.state === "incluse") {
      await reprendreEtape(ctx, e, { instance, client, repertoire: rep, sansCapture, role, contrat, logIndex, ecrire });
      etat.deja++;
      return true;
    }
    return false;
  };
  await ctx.op("OP-5", async () => {
    for (const [role, k] of Object.entries(comptes)) {
      const a = C.compteDuRole(m, role);
      if (!a || a.address !== adresseCle(k)) throw new Arret("compte_inattendu", "OP-5", `${role} ${adresseCle(k)} ≠ compte de rôle ${a?.address}`);
    }
    verifierRolesDistincts(m);
    const admin = String(await client.vue(csr, "CuratorSetRegistry", "admin")).toLowerCase();
    if (admin !== adresseCle(comptes.administrateur_registre)) throw new Arret("pas_administrateur", "OP-5", `CuratorSetRegistry.admin() = ${admin}, pas l'administrateur du registre ${adresseCle(comptes.administrateur_registre)}`);
  });
  // 1. jeu_approbateurs
  const eJeu = etape(d, "jeu_approbateurs", d.organisation.slug);
  const art = artefact("CuratorSet");
  const args = C.argumentsConstructeur("CuratorSet", { initial_admin: d.approvers.set_admin, members: d.approvers.members, threshold: d.approvers.threshold });
  const data = art.bytecode + args.slice(2);
  const dep = comptes.deployeur;
  let setAdresse = null;
  if (await reprise(eJeu, { role: "jeu_approbateurs", contrat: eJeu.contract ?? null, logIndex: null })) setAdresse = eJeu.contract;
  if (fait(eJeu)) {
    if (setAdresse === null) etat.deja++;
    setAdresse = eJeu.contract ?? curatorSetDuDossier(d, rep) ?? (sansCapture ? String((await client.appel("eth_getTransactionReceipt", [eJeu.transaction_hash])).contractAddress).toLowerCase() : null);
    if (!setAdresse) throw new Arret("entree_illisible", null, `étape jeu_approbateurs faite mais adresse du jeu introuvable : ni contract dans le dossier ni index ${eJeu.capture} dans ${rep} (EX-7.16)`);
  } else {
    await ctx.op("OP-4", async () => {
      const r = C.verifierDossierInscription(d, { schemas: schemas(), nature: m.nature, comptes: m.accounts.map((a) => a.address), ...optionsProvision(m) });
      if (r.status !== "reussi") throw new Arret(r.code === "entree_illisible" ? "jeu_invalide" : r.code, "OP-4", r.detail);
      if (await client.vue(csr, "CuratorSetRegistry", "isRegistered", [orgId])) {
        // EX-7.16 : un jeu déjà assigné n'est adopté que s'il est celui du dossier et qu'il sort d'un envoi de ce déployeur.
        const set = String(await client.vue(csr, "CuratorSetRegistry", "curatorSetOf", [orgId])).toLowerCase();
        const conforme = async () => {
          try {
            if (String(await client.vue(set, "CuratorSet", "admin")).toLowerCase() !== d.approvers.set_admin) return false;
            if (Number(await client.vue(set, "CuratorSet", "getThreshold")) !== d.approvers.threshold) return false;
            if (Number(await client.vue(set, "CuratorSet", "getCuratorCount")) !== d.approvers.members.length) return false;
            for (const a of d.approvers.members) if (!(await client.vue(set, "CuratorSet", "isCurator", [a]))) return false;
            return true;
          } catch {
            return false;
          }
        };
        const envoi = envoisCorrespondants(rep, { from: adresseCle(dep), to: null, data }).find((e) => C.adresseCreation(e.from, e.nonce) === set);
        if (!envoi || !(await conforme())) throw new Arret("organisation_existante", "OP-4", `l'organisation ${d.organisation.slug} a déjà un jeu (${set}) qui n'est pas celui que ce dossier a déployé (EX-6.3)`);
        majEtape(eJeu, { state: "envoyee", transaction_hash: envoi.transaction_hash, contract: set });
        ecrire();
      }
    });
    if (eJeu.state === "envoyee") {
      await reprendreEtape(ctx, eJeu, { instance, client, repertoire: rep, sansCapture, role: "jeu_approbateurs", contrat: eJeu.contract, logIndex: null, ecrire });
      setAdresse = eJeu.contract;
      etat.deja++;
    }
  }
  if (setAdresse === null) {
    await verifierExpediteur(ctx, { client, instance, from: adresseCle(dep), repertoire: rep });
    // L'adresse CREATE dépend du nonce : il est retenu une fois, plancher compris (EX-8.14), et imposé à l'envoi.
    await assurerLiaisonPq(ctx, { instance, client, cle: dep, delai });
    const nonce = await nonceASigner(client, adresseCle(dep), rep);
    const attendue = C.adresseCreation(adresseCle(dep), nonce);
    const r = await envoyer(ctx, {
      instance,
      client,
      cle: dep,
      repertoire: rep,
      sansCapture,
      delai,
      nonceImpose: nonce,
      appel: {
        objet: "deploiement",
        to: null,
        data,
        role: "jeu_approbateurs",
        contrat: attendue,
        logIndex: null,
        ...suiviEtape(eJeu, ecrire, { contrat: attendue }),
        evenement: async (recu) => {
          exigerOP11(String(recu.contractAddress).toLowerCase() === attendue, `contrat créé ${recu.contractAddress} au lieu de CREATE(déployeur, ${nonce}) = ${attendue}`);
          const ev = journaux(recu, attendue, "CuratorSet");
          exigerOP11(ev.some((e) => e.name === "AdminAccepted" && BigInt(e.args[0]) === 0n && e.args[1].toLowerCase() === d.approvers.set_admin), "AdminAccepted(0, administrateur du jeu) absent");
          const ajoutes = ev.filter((e) => e.name === "CuratorAdded").map((e) => e.args[0].toLowerCase()).sort();
          exigerOP11(egalJSON(ajoutes, d.approvers.members), `CuratorAdded ${JSON.stringify(ajoutes)} au lieu des membres du dossier`);
          exigerOP11(ev.some((e) => e.name === "ThresholdUpdated" && Number(e.args[0]) === d.approvers.threshold), "ThresholdUpdated(seuil) absent");
        },
        relecture: async (bloc) => {
          exigerOP12(Number(await client.vue(attendue, "CuratorSet", "getThreshold", [], bloc)) === d.approvers.threshold, "getThreshold relu différent");
          exigerOP12(Number(await client.vue(attendue, "CuratorSet", "getCuratorCount", [], bloc)) === d.approvers.members.length, "getCuratorCount relu différent");
          for (const a of d.approvers.members) exigerOP12(await client.vue(attendue, "CuratorSet", "isCurator", [a], bloc), `isCurator(${a}) relu faux`);
          exigerOP12(String(await client.vue(attendue, "CuratorSet", "admin", [], bloc)).toLowerCase() === d.approvers.set_admin, "admin relu différent de la clé de gouvernance");
        },
      },
    });
    majEtape(eJeu, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture, contract: attendue });
    setAdresse = attendue;
    etat.faits++;
    ecrire();
  }
  // 2. assignation
  const eAss = etape(d, "assignation", d.organisation.slug);
  const dataAss = C.donneesAppel("setCuratorSet", { org_id: orgId, curator_set: setAdresse });
  const adm = comptes.administrateur_registre;
  const repriseAss = await reprise(eAss, { role: "assignation", contrat: csr, logIndex: 0 });
  if (fait(eAss)) {
    if (!repriseAss) etat.deja++;
  } else {
    // 7.6, pas 2 : lecture de curatorSetOf avant tout envoi (setCuratorSet n'a pas de garde contre le même jeu).
    const courant = String(await client.vue(csr, "CuratorSetRegistry", "curatorSetOf", [orgId])).toLowerCase();
    if (courant === setAdresse) {
      let envoi = envoisCorrespondants(rep, { from: adresseCle(adm), to: csr, data: dataAss })[0] ?? null;
      if (!envoi) {
        // Envoi absent du répertoire : la transaction est retrouvée par eth_getLogs de CuratorSetAssigned (EX-5.11, tranches de 16 384 blocs).
        const tete = BigInt(await client.appel("eth_blockNumber", []));
        const depuis = eJeu.block_number ? BigInt(eJeu.block_number) : tete > 16383n ? tete - 16383n : 0n;
        const journauxAss = await client.appel("eth_getLogs", [{ fromBlock: C.quantiteRPC(depuis), toBlock: "latest", address: csr, topics: [C.EVENEMENTS.CuratorSetAssigned.topic, orgId] }]);
        const j = (journauxAss ?? []).find((x) => "0x" + x.topics[2].slice(26).toLowerCase() === setAdresse);
        if (j) envoi = { transaction_hash: String(j.transactionHash).toLowerCase() };
      }
      if (!envoi) throw new Arret("organisation_existante", "OP-4", `curatorSetOf(${orgId}) vaut déjà ${setAdresse} sans envoi ni journal retrouvé : reprise impossible`);
      majEtape(eAss, { state: "envoyee", transaction_hash: envoi.transaction_hash });
      ecrire();
      await reprendreEtape(ctx, eAss, { instance, client, repertoire: rep, sansCapture, role: "assignation", contrat: csr, logIndex: 0, ecrire });
      etat.deja++;
    } else if (courant !== C.ADRESSE_NULLE) {
      throw new Arret("organisation_existante", "OP-4", `l'organisation ${d.organisation.slug} a déjà le jeu ${courant}, qui n'est pas celui du dossier (${setAdresse}) : un changement de jeu suit 8.5`);
    } else {
      await verifierExpediteur(ctx, { client, instance, from: adresseCle(adm), repertoire: rep });
      const r = await envoyer(ctx, {
        instance,
        client,
        cle: adm,
        repertoire: rep,
        sansCapture,
        delai,
        appel: {
          objet: "appel",
          to: csr,
          data: dataAss,
          role: "assignation",
          contrat: csr,
          logIndex: 0,
          ...suiviEtape(eAss, ecrire),
          evenement: async (recu) => {
            const ev = journaux(recu, csr, "CuratorSetRegistry").filter((e) => e.name === "CuratorSetAssigned");
            exigerOP11(ev.length === 1 && ev[0].args[0] === orgId && ev[0].args[1].toLowerCase() === setAdresse && ev[0].args[2].toLowerCase() === C.ADRESSE_NULLE, "CuratorSetAssigned(orgId, jeu, 0x0…0) absent ou différent");
          },
          relecture: async (bloc) => exigerOP12(String(await client.vue(csr, "CuratorSetRegistry", "curatorSetOf", [orgId], bloc)).toLowerCase() === setAdresse, "curatorSetOf relu différent"),
        },
      });
      majEtape(eAss, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture });
      etat.faits++;
      ecrire();
    }
  }
  // 3. lecture_jeu (CT-3 EX-8.1)
  const eLec = etape(d, "lecture_jeu", d.organisation.slug);
  let setRead = null;
  if (fait(eLec)) {
    etat.deja++;
    setRead = { height: eLec.block_number, block_hash: eLec.block_hash, threshold: d.approvers.threshold, size: d.approvers.members.length, members: d.approvers.members };
  } else {
    const source = { requete: (methode, params) => client.appel(methode, params) };
    const lu = await lireJeu(source, { approver_set: { source: "registre", chain_id: m.evm_chain_id, registry: csr, set: setAdresse }, org_id: orgId, adresses: d.approvers.members, depuis: Math.max(0, (eJeu.block_number ?? 1) - 1) });
    if (lu.status !== "lu") throw new Arret("jeu_invalide", "OP-12", `lecture du jeu (CT-3 EX-8.1) illisible : ${lu.cause}`);
    if (lu.jeu.threshold.required !== d.approvers.threshold || !egalJSON(lu.jeu.members, d.approvers.members)) throw new Arret("jeu_invalide", "OP-12", "jeu lu différent du dossier");
    if (eAss.block_number !== null && lu.jeu.height < eAss.block_number) throw new Arret("jeu_invalide", "OP-12", "lecture à une hauteur antérieure à l'assignation");
    majEtape(eLec, { state: "faite", block_number: lu.jeu.height, block_hash: lu.jeu.block_hash });
    setRead = { height: lu.jeu.height, block_hash: lu.jeu.block_hash, threshold: lu.jeu.threshold.required, size: lu.jeu.threshold.size, members: lu.jeu.members };
    etat.faits++;
    ecrire();
  }
  // 4. approvisionnement de chaque clé de chaîne, à la provision P recalculée (OP-4)
  const funded = [];
  for (const rec of d.recorders) {
    const e = etape(d, "approvisionnement", rec.chain_key);
    const repriseE = await reprise(e, { role: "approvisionnement", contrat: null, logIndex: null });
    if (fait(e)) {
      if (!repriseE) etat.deja++;
      funded.push({ chain_key: rec.chain_key, transaction_hash: e.transaction_hash, deja_fait: true });
      continue;
    }
    const solde = BigInt(await client.appel("eth_getBalance", [rec.chain_key, "latest"]));
    if (solde >= P) {
      majEtape(e, { state: "faite" });
      etat.deja++;
      funded.push({ chain_key: rec.chain_key, transaction_hash: null, deja_fait: true });
      ecrire();
      continue;
    }
    const valeur = P - solde;
    const tre = comptes.tresorerie;
    await relayerLiaisonDestinatairePq(ctx, { instance, client, cle: tre, vers: rec.chain_key, liaison: rec.chain_key_pq_binding, repertoire: rep, delai });
    await verifierExpediteur(ctx, { client, instance, from: adresseCle(tre), value: valeur, repertoire: rep, destinataire: rec.chain_key, provisionDestinataire: P });
    const r = await envoyer(ctx, {
      instance,
      client,
      cle: tre,
      repertoire: rep,
      sansCapture,
      delai,
      appel: {
        objet: "approvisionnement",
        to: rec.chain_key,
        data: "0x",
        value: valeur,
        provision: P,
        role: "approvisionnement",
        contrat: null,
        logIndex: null,
        ...suiviEtape(e, ecrire),
        evenement: async (recu) => exigerOP11(recu.logs.length === 0, "un virement n'émet aucun journal"),
        relecture: async (bloc) => exigerOP12(BigInt(await client.appel("eth_getBalance", [rec.chain_key, bloc])) >= P, "solde relu sous la provision"),
      },
    });
    majEtape(e, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture });
    funded.push({ chain_key: rec.chain_key, transaction_hash: r.transaction_hash, amount_wei: valeur.toString() });
    etat.faits++;
    ecrire();
  }
  const ref = (s) => ({ transaction_hash: s.transaction_hash, block_number: s.block_number, block_hash: s.block_hash, capture: s.capture });
  if (etat.faits === 0 && etat.deja === 0) throw new Arret("transaction_en_attente", "OP-3", "aucune étape faite ni reprise");
  return {
    result: etat.faits === 0 ? "deja_fait" : "reussi",
    outputs: { curator_set: setAdresse, set_deployment: ref(eJeu), assignment: ref(eAss), set_read: setRead, funded },
  };
}

/**
 * EX-8.21 : l'exploitant ne relaie une administration du jeu et n'approvisionne
 * une clé de chaîne que sur confirmation hors bande du client, consignée comme
 * la demande écrite d'EX-8.10 : --confirmation <fichier> (non vide), dont le
 * SHA-256 va dans outputs.confirmation_sha256 ; refus `usage` sans elle
 * (CT-4 EX-8.21, TA-73).
 */
function confirmationHorsBande(o) {
  const f = exigerOption(o, "confirmation");
  const octets = lireOctets(f);
  if (!octets.length) throw new Arret("entree_illisible", null, "--confirmation : le fichier de la confirmation hors bande du client est vide (EX-8.21)");
  return sha256(octets);
}

// --- approvisionner ---------------------------------------------------------

async function cmdApprovisionner(ctx) {
  const o = ctx.options;
  const confirmationSha256 = confirmationHorsBande(o);
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const vers = C.adresseMinuscule(exigerOption(o, "vers"));
  const c = adressesContrats(m);
  const fDossier = o.dossier ? path.resolve(o.dossier) : null;
  const d = fDossier ? lireDossier(fDossier) : null;
  if (d) verifierDossierInstance(d, instance);
  let demande = null;
  if (o.demande) {
    demande = lireJSONFichier(o.demande);
    const e = conforme(demande, C.ID_SCHEMA_OPERATIONS, "#/$defs/demande_signature");
    if (e.length) throw new Arret("entree_illisible", null, `--demande non conforme : ${e[0].chemin} : ${e[0].message}`);
  }
  // 8.7 : --budget-jour est un entier positif, par défaut celui du dossier ou d'un journal horaire.
  let budget;
  if (o["budget-jour"] !== undefined) {
    if (!/^[1-9][0-9]{0,15}$/.test(String(o["budget-jour"]))) throw new Arret("usage", null, "--budget-jour : entier positif, en gaz (8.7)");
    budget = Number(o["budget-jour"]);
  } else budget = d?.funding.daily_budget_gas ?? C.BUDGET_JOUR_DEFAUT;
  const tre = comptesExploitant(o, instance, ["tresorerie"]).tresorerie;
  // OP-5 : trésorerie de son rôle ; destinataire admis par EX-8.20.
  let admission = null;
  await ctx.op("OP-5", async () => {
    const t = C.compteDuRole(m, "tresorerie");
    if (!t || t.address !== adresseCle(tre)) throw new Arret("compte_inattendu", "OP-5", `trésorerie ${adresseCle(tre)} ≠ compte de rôle ${t?.address}`);
    if (d && d.recorders.some((r) => r.chain_key === vers)) admission = "dossier";
    else if (demande && demande.operation === "inscription" && demande.evm_chain_id === m.evm_chain_id && demande.contract === c.recorder_registry && demande.fields?.chain_key === vers) admission = "demande";
    else if (o["org-id"] !== undefined && (await client.vue(c.recorder_registry, "RecorderRegistry", "isActiveRecorder", [String(o["org-id"]).toLowerCase(), vers]))) admission = "cle_active";
    else {
      const compte = m.accounts.find((a) => a.address === vers && a.to_height === null);
      if (compte) admission = `compte:${compte.role}`;
    }
    if (!admission) throw new Arret("compte_inattendu", "OP-5", `destinataire ${vers} hors d'EX-8.20 : ni clé de chaîne d'un dossier (--dossier), ni d'une demande d'inscription (--demande), ni clé active (--org-id), ni compte du manifeste`);
  });
  // OP-3 : le budget retenu ne dépasse pas fees.max_daily_budget_gas quand le manifeste le fixe (EX-8.20).
  await ctx.op("OP-3", async () => plafondBudget(m, budget, "budget journalier", "OP-3"));
  const { provision_wei: P, refill_below_wei: seuil } = C.provision(m.fees, budget);
  const avant = BigInt(await client.appel("eth_getBalance", [vers, "latest"]));
  const out = { to: vers, admitted_as: admission, confirmation_sha256: confirmationSha256, balance_before_wei: avant.toString(), provision_wei: P.toString(), refill_below_wei: seuil.toString(), daily_budget_gas: budget, consumption_since_last_funding_wei: null, elapsed_seconds: null, review: o["apres-examen"] ?? null };
  // Étape approvisionnement du dossier (EX-7.16) : une étape envoyee ou incluse se reprend par la capture de sa transaction.
  const e = d ? etape(d, "approvisionnement", vers) : null;
  const ecrire = () => {
    completerResultat(d, sansCapture ? null : rep);
    ecrireDossier(fDossier, d);
  };
  if (e && (e.state === "envoyee" || e.state === "incluse")) {
    await reprendreEtape(ctx, e, { instance, client, repertoire: rep, sansCapture, role: "approvisionnement", contrat: null, logIndex: null, ecrire });
    const apres = BigInt(await client.appel("eth_getBalance", [vers, "latest"]));
    return { result: "deja_fait", outputs: { ...out, balance_after_wei: apres.toString(), transaction_hash: e.transaction_hash, block_number: e.block_number, capture: e.capture } };
  }
  const suivi = e && e.state === "a_faire";
  // EX-8.18 : consommation depuis le dernier approvisionnement capturé.
  const derniers = lireIndexCaptures(rep, ctx)
    .map(({ index }) => index)
    .filter((i) => i.role === "approvisionnement" && i.sending?.to === vers && i.files.block.name === `bloc-${i.block_number}.json`)
    .sort((a, b) => b.block_number - a.block_number);
  let bloc = null;
  if (derniers.length) {
    try {
      bloc = JSON.parse(fs.readFileSync(path.join(rep, derniers[0].files.block.name), "utf8")).result ?? null;
    } catch {
      bloc = null;
    }
    if (!bloc || typeof bloc.timestamp !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(bloc.timestamp)) throw new Arret("entree_illisible", null, `${derniers[0].files.block.name} : en-tête du dernier approvisionnement capturé illisible dans ${rep} (EX-8.18)`);
  }
  if (bloc) {
    const tete = await client.appel("eth_getBlockByNumber", ["latest", false]);
    const ecoule = Number(BigInt(tete.timestamp) - BigInt(bloc.timestamp));
    const conso = P - avant;
    out.consumption_since_last_funding_wei = conso > 0n ? conso.toString() : "0";
    out.elapsed_seconds = ecoule;
    out.twice_budget_wei = ((2n * BigInt(budget) * BigInt(Math.max(ecoule, 1))) / 86400n).toString();
  }
  // Au-dessus du seuil de recomplément, rien à verser (8.7) ; en dessous, le
  // recomplément d'un expéditeur qui a consommé plus de deux fois son budget
  // depuis le dernier approvisionnement attend l'examen (EX-4.20, EX-8.18).
  if (avant >= seuil) {
    if (suivi) {
      majEtape(e, { state: "faite" });
      ecrire();
    }
    return { result: "deja_fait", outputs: { ...out, balance_after_wei: avant.toString() } };
  }
  if (out.twice_budget_wei !== undefined && BigInt(out.consumption_since_last_funding_wei) > BigInt(out.twice_budget_wei) && !o["apres-examen"]) {
    throw new Arret("examen_requis", null, `consommation ${out.consumption_since_last_funding_wei} wei depuis le dernier approvisionnement (${out.elapsed_seconds} s) au-delà de deux fois le budget de la même durée (${out.twice_budget_wei} wei) : examen par l'exploitant, puis --apres-examen <motif> (EX-8.18)`, { outputs: out });
  }
  const valeur = P - avant;
  await relayerLiaisonDestinatairePq(ctx, { instance, client, cle: tre, vers, liaison: d?.recorders?.find((x) => x.chain_key === vers)?.chain_key_pq_binding, repertoire: rep, delai: delaiDe(o) });
  await verifierExpediteur(ctx, { client, instance, from: adresseCle(tre), value: valeur, repertoire: rep, destinataire: vers, provisionDestinataire: P });
  const r = await envoyer(ctx, {
    instance,
    client,
    cle: tre,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "approvisionnement",
      to: vers,
      data: "0x",
      value: valeur,
      provision: P,
      role: "approvisionnement",
      contrat: null,
      logIndex: null,
      ...(suivi ? suiviEtape(e, ecrire) : {}),
      evenement: async (recu) => exigerOP11(recu.logs.length === 0, "un virement n'émet aucun journal"),
      relecture: async (bloc) => exigerOP12(BigInt(await client.appel("eth_getBalance", [vers, bloc])) >= P, "solde relu sous la provision"),
    },
  });
  if (suivi) {
    majEtape(e, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture });
    ecrire();
  }
  const apres = BigInt(await client.appel("eth_getBalance", [vers, "latest"]));
  return { result: "reussi", outputs: { ...out, balance_after_wei: apres.toString(), amount_wei: valeur.toString(), transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, capture: r.capture } };
}

// --- condense ---------------------------------------------------------------

async function cmdCondense(ctx, positionnels) {
  const o = ctx.options;
  const operation = positionnels[0];
  if (!["inscription", "revocation", "cloture", "ancre", "administration_jeu"].includes(operation)) throw new Arret("usage", null, "condense <inscription | revocation | cloture | ancre | administration_jeu>");
  const sortieF = path.resolve(exigerOption(o, "sortie"));
  if (fs.existsSync(sortieF) && !o.force) throw new Arret("usage", null, `${sortieF} existe déjà`);
  const { client, m, tete, sansCapture } = await preparer(ctx);
  const c = adressesContrats(m);
  let fields;
  let contract;
  let vue;
  let orgId = null;
  let expiresAt = null;
  switch (operation) {
    case "inscription": {
      if (o.dossier) {
        const d = lireDossier(o.dossier);
        const keyId = exigerOption(o, "key-id");
        const r = d.recorders.find((x) => x.key_id === keyId);
        if (!r) throw new Arret("usage", null, `clé ${keyId} absente du dossier`);
        fields = { org_id: d.organisation.org_id, journal_id: r.journal_id, chain_key: r.chain_key, ed25519_public_key: r.public_key };
      } else fields = { org_id: String(exigerOption(o, "org-id")).toLowerCase(), journal_id: String(exigerOption(o, "journal-id")).toLowerCase(), chain_key: C.adresseMinuscule(exigerOption(o, "cle-chaine-adresse")), ed25519_public_key: String(exigerOption(o, "cle-ed25519")).toLowerCase() };
      contract = c.recorder_registry;
      orgId = fields.org_id;
      vue = () => client.vue(contract, "RecorderRegistry", "registerDigest", [fields.org_id, fields.journal_id, fields.chain_key, fields.ed25519_public_key]);
      break;
    }
    case "revocation": {
      orgId = String(exigerOption(o, "org-id")).toLowerCase();
      const ck = C.adresseMinuscule(exigerOption(o, "cle-chaine-adresse"));
      contract = c.recorder_registry;
      const rec = await client.vue(contract, "RecorderRegistry", "recorderOf", [orgId, ck]);
      await ctx.op("OP-8", async () => {
        if (rec.registeredAt === 0n) throw new Arret("cle_inconnue", "OP-8", `clé de chaîne ${ck} jamais inscrite chez ${orgId}`);
        if (rec.revokedAt !== 0n) throw new Arret("cle_revoquee", "OP-8", `clé de chaîne ${ck} déjà révoquée`);
      });
      fields = { org_id: orgId, chain_key: ck, registered_at: rec.registeredAt.toString() };
      vue = () => client.vue(contract, "RecorderRegistry", "revokeDigest", [orgId, ck]);
      break;
    }
    case "cloture": {
      const man = lireJSONFichier(exigerOption(o, "manifeste"));
      const meta = C.metaDuManifeste(man, o.uri === undefined || o.uri === true ? "" : String(o.uri));
      const contexteUri = contexteCloture(o.dossier ? lireDossier(o.dossier) : null, meta);
      const rep = capturesDe(o);
      if (o.expiration !== undefined && !/^[1-9][0-9]{0,8}$/.test(String(o.expiration))) throw new Arret("usage", null, "--expiration : entier positif, en secondes (EX-8.19)");
      const duree = o.expiration === undefined ? 86400 : Number(o.expiration);
      expiresAt = new Date(Math.floor(Date.now() / 1000) * 1000 + duree * 1000).toISOString();
      contract = c.period_registry;
      orgId = meta.org_id;
      await ctx.op("OP-10", async () => {
        const precedente = await periodePrecedente(client, contract, meta.org_id, meta.journal_id);
        const r = C.verifier("RG-5", () => C.verifierChampsCloture(meta, { precedente, ...contexteUri }));
        if (r.status !== "reussi") throw new Arret(r.code, "OP-10", r.detail);
        // EX-8.4 : l'ancre de la période est incluse (émise par une clé de chaîne active) et capturée dans --captures.
        const empreinte = C.empreinteAncre({ org_id: meta.org_id, journal_id: meta.journal_id, period_hash: meta.period_hash }).fingerprint;
        const l = await client.vue(c.attestation_registry, "AttestationRegistry", "lookup", [empreinte]);
        const emetteur = String(l.issuer).toLowerCase();
        if (emetteur === C.ADRESSE_NULLE) throw new Arret("ancre_manquante", "OP-10", `ancre de la période ${empreinte} absente : ancrer d'abord, puis capturer (EX-8.4)`);
        if (!(await client.vue(c.recorder_registry, "RecorderRegistry", "isActiveRecorder", [meta.org_id, emetteur]))) throw new Arret("ancre_manquante", "OP-10", `ancre ${empreinte} émise par ${emetteur}, qui n'est pas une clé de chaîne active de ${meta.org_id} (EX-8.4)`);
        // L'index qui atteste la capture doit lui-même passer CP-2 à CP-6 contre le jeu du manifeste : un fichier déposé ne vaut rien.
        const capturee = lireIndexCaptures(rep, ctx)
          .filter(({ index }) => index.role === "ancre" && index.contract === c.attestation_registry)
          .filter(({ index }) => (recuDeIndex(rep, index)?.logs ?? []).some((j) => j && String(j.address).toLowerCase() === c.attestation_registry && j.topics?.[0] === C.EVENEMENTS.Anchored.topic && String(j.topics?.[1]).toLowerCase() === empreinte))
          .some((x) => {
            const e = echecIndexRelu(m, rep, x);
            if (e) ctx.log(`avertissement : index ${x.nom} de l'ancre ${empreinte} écarté, ${e.check} en échec : ${e.detail}`);
            return e === null;
          });
        // Sur le réseau Hardhat (--sans-capture, EX-A.6), l'ancre incluse suffit : aucune capture n'y est faite.
        if (!capturee && !sansCapture) throw new Arret("ancre_manquante", "OP-10", `ancre ${empreinte} incluse mais sans index de capture dans ${rep} : capturer --transaction --role ancre d'abord (EX-8.4)`);
        // EX-8.19 : une seule demande de clôture par position (org_id, journal_id, first_seq).
        for (const f of fs.readdirSync(rep).filter((x) => /^demande-cloture-0x[0-9a-f]{64}\.json$/.test(x)).sort()) {
          let relayee;
          try {
            relayee = JSON.parse(fs.readFileSync(path.join(rep, f), "utf8"));
          } catch {
            continue;
          }
          const pm = relayee?.fields?.period_meta;
          if (pm && pm.org_id === meta.org_id && pm.journal_id === meta.journal_id && String(pm.first_seq) === String(meta.first_seq) && pm.period_hash !== meta.period_hash) {
            throw new Arret("demande_existante", "OP-10", `une demande de clôture du periodHash ${pm.period_hash} a déjà été relayée pour la position (${meta.org_id}, ${meta.journal_id}, ${meta.first_seq}) : ${f} ; le manifeste relayé est celui du dossier (EX-8.19)`);
          }
        }
      });
      fields = { period_meta: meta };
      vue = () => client.vue(contract, "PeriodRegistry", "periodDigest", [tupleEthers(meta)]);
      break;
    }
    case "ancre": {
      const man = lireJSONFichier(exigerOption(o, "manifeste"));
      const e = C.empreinteAncre({ org_id: man.org_id, journal_id: man.journal_id, period_hash: hachageManifeste(man) });
      fields = { fingerprint: e.fingerprint, doc_type: C.DOC_TYPE_PERIODE, issuer: C.adresseMinuscule(exigerOption(o, "emetteur")) };
      contract = c.attestation_registry;
      vue = () => client.vue(contract, "AttestationRegistry", "anchorDigest", [fields.fingerprint, fields.doc_type]);
      break;
    }
    case "administration_jeu": {
      contract = C.adresseMinuscule(exigerOption(o, "jeu"));
      const op = String(exigerOption(o, "op"));
      if (!C.OPERATIONS_JEU[op]) throw new Arret("usage", null, `--op : ${Object.keys(C.OPERATIONS_JEU).join(", ")}`);
      const arg = C.argumentOperationJeu(op, o.arg);
      const nonce = (await client.vue(contract, "CuratorSet", "opNonce")).toString();
      fields = { op, arg, nonce };
      vue = () => client.vue(contract, "CuratorSet", "adminOpDigest", [C.keccakTexte(op), arg, nonce]);
      break;
    }
  }
  const demande = { version: 0, operation, evm_chain_id: m.evm_chain_id, contract, fields, digest: null, eip191_digest: null, signer_set: null, signatures: [], prepared_at: maintenant(), ...(expiresAt ? { expires_at: expiresAt } : {}) };
  await ctx.op("OP-6", async () => {
    let calc;
    try {
      calc = C.condenseDeDemande(demande);
    } catch (err) {
      throw new Arret("condense_different", "OP-6", err.message);
    }
    const duContrat = String(await vue()).toLowerCase();
    if (duContrat !== calc.digest) throw new Arret("condense_different", "OP-6", `condensé du contrat ${duContrat} ≠ condensé recalculé ${calc.digest} (EX-6.1)`);
    demande.digest = calc.digest;
    demande.eip191_digest = calc.eip191_digest;
  });
  if (["inscription", "revocation", "cloture"].includes(operation)) {
    const set = String(await client.vue(c.curator_set_registry, "CuratorSetRegistry", "curatorSetOf", [orgId], C.quantiteRPC(tete.hauteur))).toLowerCase();
    if (set === C.ADRESSE_NULLE) throw new Arret("organisation_inconnue", "OP-8", `organisation ${orgId} sans jeu`);
    const t = Number(await client.vue(set, "CuratorSet", "getThreshold", [], C.quantiteRPC(tete.hauteur)));
    demande.signer_set = { curator_set: set, threshold: t, height: Number(tete.hauteur), block_hash: tete.hachage };
  }
  const e = conforme(demande, C.ID_SCHEMA_OPERATIONS, "#/$defs/demande_signature");
  if (e.length) throw new Error(`demande produite non conforme : ${e[0].chemin} : ${e[0].message}`);
  remplacerFichier(sortieF, texteJSON(demande));
  return { result: "reussi", outputs: { operation, digest: demande.digest, eip191_digest: demande.eip191_digest, signer_set: demande.signer_set, expires_at: expiresAt, demande: sortieF } };
}

function tupleEthers(meta) {
  return [meta.org_id, meta.journal_id, meta.period_hash, meta.root, BigInt(meta.period_start), BigInt(meta.period_end), BigInt(meta.first_seq), BigInt(meta.last_seq), meta.version, meta.uri];
}

/**
 * EX-6.8 : l'URI d'une clôture ne porte ni le slug ni le nom du journal ;
 * l'outil les lit dans le dossier d'inscription (--dossier) et les passe à
 * RG-5 ; sans dossier, seule l'URI vide est admise. Rend
 * { slug, nom_journal } ou {}.
 */
function contexteCloture(d, meta) {
  if (!d) {
    if (meta.uri !== "") throw new Arret("usage", null, "--uri non vide exige --dossier : l'URI est contrôlée contre le slug et les noms de journaux du dossier d'inscription (EX-6.8)");
    return {};
  }
  if (d.organisation.org_id !== meta.org_id) throw new Arret("usage", null, `le dossier décrit l'organisation ${d.organisation.org_id}, pas celle du manifeste (${meta.org_id})`);
  const j = d.journals.find((x) => x.journal_id === meta.journal_id);
  if (!j) throw new Arret("usage", null, `journal ${meta.journal_id} absent du dossier d'inscription`);
  return { slug: d.organisation.slug, nom_journal: j.name };
}

async function periodePrecedente(client, periodRegistry, orgId, journalId, bloc = "latest") {
  const id = await client.vue(periodRegistry, "PeriodRegistry", "latestPeriodOf", [orgId, journalId], bloc);
  if (id === 0n) return null;
  const p = await client.vue(periodRegistry, "PeriodRegistry", "getPeriod", [id], bloc);
  return { id: id.toString(), period_hash: p.periodHash.toLowerCase(), period_end: p.periodEnd.toString(), last_seq: p.lastSeq.toString() };
}

// --- signer -----------------------------------------------------------------

async function cmdSigner(ctx) {
  const o = ctx.options;
  const fDemande = path.resolve(exigerOption(o, "demande"));
  const demande = lireJSONFichier(fDemande);
  const e = conforme(demande, C.ID_SCHEMA_OPERATIONS, "#/$defs/demande_signature");
  if (e.length) throw new Arret("entree_illisible", "OP-6", `demande non conforme : ${e[0].chemin} : ${e[0].message}`);
  const ref = exigerOption(o, "cle");
  if (/^hardhat:/.test(ref) && ![C.RESEAU_DEVELOPPEMENT.evm_chain_id, C.RESEAU_ESSAI.evm_chain_id].includes(demande.evm_chain_id)) throw new Arret("reseau_non_developpement", null, "hardhat: n'est admis que pour une demande du réseau de développement (EX-7.3)");
  const cle = cleSecp(ref, null, { nom: "--cle" });
  // EX-8.19 : une demande dont expires_at est passé n'est pas signée.
  if (demande.expires_at && Date.parse(demande.expires_at) <= Date.now()) throw new Arret("demande_expiree", null, `demande expirée depuis ${demande.expires_at} : refaire la demande par condense (EX-8.19)`);
  await ctx.op("OP-6", async () => {
    let calc;
    try {
      calc = C.condenseDeDemande(demande);
    } catch (err) {
      throw new Arret("condense_different", "OP-6", err.message);
    }
    if (calc.digest !== demande.digest || calc.eip191_digest !== demande.eip191_digest) throw new Arret("condense_different", "OP-6", `condensé recalculé ${calc.digest} ≠ digest de la demande ${demande.digest} : ne pas signer (EX-7.10)`);
  });
  // EX-7.10 : les champs en clair sont écrits sur la sortie d'erreur avant de signer (l'outil ne remplace pas un portefeuille, EX-7.3).
  ctx.log(`demande ${demande.operation} pour ${demande.contract} (identifiant EVM ${demande.evm_chain_id}) : fields ${JSON.stringify(demande.fields)} ; signer_set ${JSON.stringify(demande.signer_set)} ; expires_at ${demande.expires_at ?? "absent"} ; condensé ${demande.digest}`);
  const sig = C.signerCondense(cle.privateKey, demande.digest);
  let nouvelle;
  await ctx.op("OP-7", async () => {
    if (demande.operation === "ancre" && sig.signer !== demande.fields.issuer) throw new Arret("signataire_hors_jeu", "OP-7", `la clé ${sig.signer} n'est pas l'émetteur ${demande.fields.issuer}`);
    if (["ancre", "administration_jeu"].includes(demande.operation) && demande.signatures.length) throw new Arret("signature_non_canonique", "OP-7", "la demande porte déjà sa signature");
    const r = C.verifier("RG-12", () => C.verifierSignature({ digest: demande.digest, signature: sig }));
    if (r.status !== "reussi") throw new Arret("signature_non_canonique", "OP-7", r.detail);
    try {
      nouvelle = C.insererSignature(demande, sig);
    } catch (err) {
      throw new Arret("signature_non_canonique", "OP-7", err.message);
    }
  });
  remplacerFichier(fDemande, texteJSON(nouvelle));
  const seuil = demande.signer_set?.threshold ?? 1;
  return { result: "reussi", outputs: { signer: sig.signer, signatures: nouvelle.signatures.length, threshold: seuil, complete: nouvelle.signatures.length >= seuil, demande: fDemande } };
}

// --- vérifications de demande en ligne (OP-6, OP-7) ---------------------------

async function verifierDemandeEnLigne(ctx, { client, demande, m, attendus }) {
  await ctx.op("OP-6", async () => {
    const e = conforme(demande, C.ID_SCHEMA_OPERATIONS, "#/$defs/demande_signature");
    if (e.length) throw new Arret("entree_illisible", "OP-6", `demande non conforme : ${e[0].chemin} : ${e[0].message}`);
    if (demande.evm_chain_id !== m.evm_chain_id) throw new Arret("condense_different", "OP-6", `demande de l'identifiant EVM ${demande.evm_chain_id}`);
    if (demande.operation !== attendus.operation) throw new Arret("condense_different", "OP-6", `demande ${demande.operation} au lieu de ${attendus.operation}`);
    if (demande.contract !== attendus.contract) throw new Arret("condense_different", "OP-6", `demande pour le contrat ${demande.contract} au lieu de ${attendus.contract}`);
    let calc;
    try {
      calc = C.condenseDeDemande(demande);
    } catch (err) {
      throw new Arret("condense_different", "OP-6", `condensé non recalculable : ${err.message}`);
    }
    if (calc.digest !== demande.digest || calc.eip191_digest !== demande.eip191_digest) throw new Arret("condense_different", "OP-6", `condensé recalculé ${calc.digest} ≠ ${demande.digest}`);
    const duContrat = String(await attendus.vue()).toLowerCase();
    if (duContrat !== calc.digest) throw new Arret("condense_different", "OP-6", `condensé du contrat ${duContrat} ≠ ${calc.digest} (EX-6.1)`);
  });
}

/** OP-7 pour une opération au seuil : rend les t premières signatures dans l'ordre des adresses. */
async function signaturesAuSeuil(ctx, { client, demande, set }) {
  // OP-8, partie « organisation enregistrée », avant OP-7 (7.7).
  await ctx.op("OP-8", async () => {
    if (set === C.ADRESSE_NULLE) throw new Arret("organisation_inconnue", "OP-8", `organisation ${demande.fields?.org_id ?? demande.fields?.period_meta?.org_id ?? "?"} sans jeu`);
  });
  return ctx.op("OP-7", async () => {
    const t = Number(await client.vue(set, "CuratorSet", "getThreshold"));
    let precedent = null;
    for (const s of demande.signatures) {
      const r = C.verifier("RG-12", () => C.verifierSignature({ digest: demande.digest, signature: s }));
      if (r.status !== "reussi") throw new Arret("signature_non_canonique", "OP-7", r.detail);
      if (precedent !== null && !(precedent < s.signer)) throw new Arret("signature_non_canonique", "OP-7", "signataires non distincts ou non rangés par adresse croissante (RG-13)");
      precedent = s.signer;
      if (!(await client.vue(set, "CuratorSet", "isCurator", [s.signer]))) throw new Arret("signataire_hors_jeu", "OP-7", `${s.signer} n'est pas membre du jeu ${set}`);
    }
    if (demande.signatures.length < t) throw new Arret("signatures_insuffisantes", "OP-7", `${demande.signatures.length} signature(s) pour un seuil de ${t} lu à la tête (le seuil a pu changer, EX-8.11)`);
    return C.signaturesPourTransaction(demande, t).map(({ v, r, s }) => ({ v, r, s }));
  });
}

// --- inscrire-cle et revoquer-cle -------------------------------------------

function expediteur(ctx, instance, { defautRef }) {
  const o = ctx.options;
  if (o.relayeur) return { cle: cleSecp(o.relayeur, instance, { nom: "--relayeur" }), relayeur: true };
  if (o.expediteur) return { cle: cleSecp(o.expediteur, instance, { nom: "--expediteur" }), relayeur: false };
  return { cle: cleSecp(defautRef, instance, { nom: "--cle-chaine" }), relayeur: false };
}

async function verifierRelayeur(ctx, m, exp) {
  if (!exp.relayeur) return;
  await ctx.op("OP-5", async () => {
    const r = C.compteDuRole(m, "relayeur");
    if (!r || r.address !== adresseCle(exp.cle)) throw new Arret("compte_inattendu", "OP-5", `relayeur ${adresseCle(exp.cle)} ≠ compte de rôle relayeur ${r?.address}`);
  });
}

/** Plus grande tranche de blocs d'un `eth_getLogs` (EX-5.11, borne du nœud). */
const TRANCHE_JOURNAUX = 16384n;
/** Refus pour débit d'un nœud (noorcore : erreur `-32000`, message `rate limited`) ; OP-8, complément du 2026-11-16. */
const REFUS_DEBIT = /\brate limited\b/i;
/** Première pause après un refus pour débit, doublée à chaque refus. */
const PAUSE_DEBIT_MS = 250;
/** Plafond d'une pause après un refus pour débit. */
const PAUSE_DEBIT_MAX_MS = 4000;
/** Somme des pauses admises pour une même tranche ; au-delà, la lecture est impossible. */
const ATTENTE_DEBIT_MAX_MS = 30000;

/**
 * CT-4 OP-8 (complément du 2026-11-16 ; CT-5 EX-9.4) : la première inscription de la clé de chaîne `chainKey` sous une
 * autre organisation que `orgId` au `RecorderRegistry` en service, active ou révoquée, ou `null`. Lue par `eth_getLogs`
 * des événements `RecorderRegistered` dont le deuxième sujet indexé est cette clé de chaîne, du bloc de déploiement du
 * contrat (manifeste de l'instance) à la tête, en tranches de 16 384 blocs (EX-5.11). Une lecture impossible arrête
 * la commande : la vérification n'est pas faite. Un refus pour débit du nœud (`-32000`, `rate limited`) ne dit rien
 * des journaux : la tranche est redemandée aux mêmes paramètres après une pause de 250 ms, doublée à chaque refus et
 * plafonnée à 4 s, tant que les pauses de la tranche ne dépassent pas 30 s ; au-delà, la lecture est impossible.
 */
async function inscriptionAilleurs(client, { contrat, depuis, orgId, chainKey }) {
  const sujet = "0x" + "0".repeat(24) + chainKey.slice(2).toLowerCase();
  const topic = C.EVENEMENTS.RecorderRegistered.topic;
  let tete;
  try {
    tete = BigInt(await client.appel("eth_blockNumber", []));
    for (let de = BigInt(depuis); de <= tete; de += TRANCHE_JOURNAUX) {
      const a = de + TRANCHE_JOURNAUX - 1n < tete ? de + TRANCHE_JOURNAUX - 1n : tete;
      const params = [{ fromBlock: C.quantiteRPC(de), toBlock: C.quantiteRPC(a), address: contrat, topics: [topic, null, sujet] }];
      let journaux;
      for (let p = PAUSE_DEBIT_MS, cumul = 0; ; cumul += p, p = Math.min(2 * p, PAUSE_DEBIT_MAX_MS)) {
        try {
          journaux = await client.appel("eth_getLogs", params);
          break;
        } catch (err) {
          if (!(err instanceof ErreurRPC) || !REFUS_DEBIT.test(err.message) || cumul + p > ATTENTE_DEBIT_MAX_MS) throw err;
          await new Promise((ok) => setTimeout(ok, p));
        }
      }
      for (const j of Array.isArray(journaux) ? journaux : []) {
        const t = (j?.topics ?? []).map((x) => String(x).toLowerCase());
        if (String(j?.address).toLowerCase() !== contrat.toLowerCase() || t[0] !== topic || t[2] !== sujet || t.length < 4) continue;
        if (t[1] !== orgId.toLowerCase()) return { org_id: t[1], block_number: Number(BigInt(j.blockNumber)), transaction_hash: String(j.transactionHash).toLowerCase() };
      }
    }
  } catch (err) {
    if (err instanceof ErreurRPC) throw new Arret("noeud_injoignable", "OP-2", `eth_getLogs de RecorderRegistered : ${err.message} ; l'inscription de ${chainKey} sous une autre organisation n'a pas pu être vérifiée (OP-8)`);
    throw err;
  }
  return null;
}

async function cmdInscrireCle(ctx) {
  const o = ctx.options;
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const demande = lireJSONFichier(exigerOption(o, "demande"));
  const c = adressesContrats(m);
  const f = demande.fields ?? {};
  if (!o.relayeur && !o.expediteur) exigerOption(o, "cle-chaine");
  const exp = expediteur(ctx, instance, { defautRef: o["cle-chaine"] });
  if (!exp.relayeur && !o.expediteur && adresseCle(exp.cle) !== f.chain_key) throw new Arret("compte_inattendu", null, `--cle-chaine ${adresseCle(exp.cle)} n'est pas la clé de chaîne de la demande ${f.chain_key}`);
  await verifierRelayeur(ctx, m, exp);
  await verifierDemandeEnLigne(ctx, { client, demande, m, attendus: { operation: "inscription", contract: c.recorder_registry, vue: () => client.vue(c.recorder_registry, "RecorderRegistry", "registerDigest", [f.org_id, f.journal_id, f.chain_key, f.ed25519_public_key]) } });
  const fDossier = o.dossier ? path.resolve(o.dossier) : null;
  const d = fDossier ? lireDossier(fDossier) : null;
  if (d) verifierDossierInstance(d, instance);
  const rec = d?.recorders.find((x) => x.chain_key === f.chain_key && x.public_key === f.ed25519_public_key) ?? null;
  const e = d && rec ? etape(d, "inscription", rec.key_id) : null;
  const ecrire = () => {
    completerResultat(d, sansCapture ? null : rep);
    ecrireDossier(fDossier, d);
  };
  // EX-7.16 : une étape envoyee ou incluse se reprend par la capture de sa transaction, jamais par un renvoi.
  if (e && (e.state === "envoyee" || e.state === "incluse")) {
    await reprendreEtape(ctx, e, { instance, client, repertoire: rep, sansCapture, role: "inscription", contrat: c.recorder_registry, logIndex: 0, ecrire });
    return { result: "deja_fait", outputs: { transaction_hash: e.transaction_hash, block_number: e.block_number, capture: e.capture, is_active_recorder: true } };
  }
  // 7.11 : deja_fait dès que recorderOf est actif sous le même journalId et la même clé Ed25519 que la demande, dossier ou non.
  const actuel = await client.vue(c.recorder_registry, "RecorderRegistry", "recorderOf", [f.org_id, f.chain_key]);
  if (actuel.registeredAt !== 0n && actuel.revokedAt === 0n && actuel.ed25519PubKey.toLowerCase() === f.ed25519_public_key && actuel.journalId.toLowerCase() === f.journal_id) {
    if (e && e.state === "a_faire") {
      majEtape(e, { state: "faite" });
      ecrire();
    }
    return { result: "deja_fait", outputs: { transaction_hash: e?.transaction_hash ?? null, block_number: e?.block_number ?? null, capture: e?.capture ?? null, is_active_recorder: true, registered_at: actuel.registeredAt.toString() } };
  }
  const set = String(await client.vue(c.curator_set_registry, "CuratorSetRegistry", "curatorSetOf", [f.org_id])).toLowerCase();
  const sigs = await signaturesAuSeuil(ctx, { client, demande, set });
  await ctx.op("OP-8", async () => {
    if (actuel.revokedAt !== 0n) throw new Arret("cle_revoquee", "OP-8", `clé de chaîne ${f.chain_key} révoquée : jamais réinscrite (EX-8.8)`);
    if (actuel.registeredAt !== 0n) throw new Arret("cle_deja_active", "OP-8", `clé de chaîne ${f.chain_key} déjà inscrite`);
    const parCle = await client.vue(c.recorder_registry, "RecorderRegistry", "recorderByPubKey", [f.org_id, f.ed25519_public_key]);
    if (parCle.chainKey !== "0x0000000000000000000000000000000000000000" && parCle.revokedAt === 0n) throw new Arret("cle_ed25519_active", "OP-8", `clé Ed25519 active sous ${parCle.chainKey.toLowerCase()}`);
    // Complément du 2026-11-16 (CT-5 EX-9.4) : une clé de chaîne ne sert qu'une organisation ; le contrat, qui indexe
    // les enregistreurs par organisation, ne l'empêche pas.
    const ailleurs = await inscriptionAilleurs(client, { contrat: c.recorder_registry, depuis: C.contratEnService(m, "RecorderRegistry").block_number ?? 0, orgId: f.org_id, chainKey: f.chain_key });
    if (ailleurs) throw new Arret("cle_chaine_autre_organisation", "OP-8", `clé de chaîne ${f.chain_key} déjà inscrite sous l'organisation ${ailleurs.org_id} (bloc ${ailleurs.block_number}, transaction ${ailleurs.transaction_hash})`);
  });
  await verifierExpediteur(ctx, { client, instance, from: adresseCle(exp.cle), repertoire: rep });
  const r = await envoyer(ctx, {
    instance,
    client,
    cle: exp.cle,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "appel",
      to: c.recorder_registry,
      data: C.donneesAppel("registerRecorder", { org_id: f.org_id, journal_id: f.journal_id, chain_key: f.chain_key, ed25519_public_key: f.ed25519_public_key, signatures: sigs }),
      role: "inscription",
      contrat: c.recorder_registry,
      logIndex: 0,
      ...(e && e.state === "a_faire" ? suiviEtape(e, ecrire) : {}),
      evenement: async (recu) => {
        const ev = journaux(recu, c.recorder_registry, "RecorderRegistry").filter((x) => x.name === "RecorderRegistered");
        exigerOP11(ev.length === 1 && ev[0].args[0] === f.org_id && ev[0].args[1].toLowerCase() === f.chain_key && ev[0].args[2] === f.journal_id && ev[0].args[3] === f.ed25519_public_key && ev[0].args[4].toLowerCase() === adresseCle(exp.cle), "RecorderRegistered absent ou différent des valeurs envoyées");
      },
      relecture: async (bloc) => {
        exigerOP12(await client.vue(c.recorder_registry, "RecorderRegistry", "isActiveRecorder", [f.org_id, f.chain_key], bloc), "isActiveRecorder relu faux");
        exigerOP12((await client.vue(c.recorder_registry, "RecorderRegistry", "recorderByPubKey", [f.org_id, f.ed25519_public_key], bloc)).chainKey.toLowerCase() === f.chain_key, "recorderByPubKey relu différent");
      },
    },
  });
  if (e) {
    majEtape(e, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture });
    ecrire();
  }
  return { result: "reussi", outputs: { transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, capture: r.capture, is_active_recorder: true, retention: r.marge } };
}

async function cmdRevoquerCle(ctx) {
  const o = ctx.options;
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const demande = lireJSONFichier(exigerOption(o, "demande"));
  const c = adressesContrats(m);
  const f = demande.fields ?? {};
  if (!o.relayeur && !o.expediteur && !o["cle-chaine"]) throw new Arret("usage", null, "--relayeur, --expediteur ou --cle-chaine est obligatoire");
  const exp = expediteur(ctx, instance, { defautRef: o["cle-chaine"] });
  await verifierRelayeur(ctx, m, exp);
  await verifierDemandeEnLigne(ctx, { client, demande, m, attendus: { operation: "revocation", contract: c.recorder_registry, vue: () => client.vue(c.recorder_registry, "RecorderRegistry", "revokeDigest", [f.org_id, f.chain_key]) } });
  const actuel = await client.vue(c.recorder_registry, "RecorderRegistry", "recorderOf", [f.org_id, f.chain_key]);
  if (actuel.revokedAt !== 0n && actuel.registeredAt.toString() === f.registered_at) return { result: "deja_fait", outputs: { is_active_recorder: false, revoked_at: actuel.revokedAt.toString() } };
  const set = String(await client.vue(c.curator_set_registry, "CuratorSetRegistry", "curatorSetOf", [f.org_id])).toLowerCase();
  const sigs = await signaturesAuSeuil(ctx, { client, demande, set });
  await ctx.op("OP-8", async () => {
    if (actuel.registeredAt === 0n) throw new Arret("cle_inconnue", "OP-8", `clé de chaîne ${f.chain_key} inconnue`);
    if (actuel.registeredAt.toString() !== f.registered_at) throw new Arret("cle_inconnue", "OP-8", `registeredAt ${actuel.registeredAt} ≠ registered_at de la demande ${f.registered_at} (EX-8.7)`);
    if (actuel.revokedAt !== 0n) throw new Arret("cle_revoquee", "OP-8", "clé déjà révoquée");
  });
  await verifierExpediteur(ctx, { client, instance, from: adresseCle(exp.cle), repertoire: rep });
  const r = await envoyer(ctx, {
    instance,
    client,
    cle: exp.cle,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "appel",
      to: c.recorder_registry,
      data: C.donneesAppel("revokeRecorder", { org_id: f.org_id, chain_key: f.chain_key, signatures: sigs }),
      role: "revocation",
      contrat: c.recorder_registry,
      logIndex: 0,
      evenement: async (recu) => {
        const ev = journaux(recu, c.recorder_registry, "RecorderRegistry").filter((x) => x.name === "RecorderRevoked");
        exigerOP11(ev.length === 1 && ev[0].args[0] === f.org_id && ev[0].args[1].toLowerCase() === f.chain_key, "RecorderRevoked absent ou différent");
      },
      relecture: async (bloc) => exigerOP12(!(await client.vue(c.recorder_registry, "RecorderRegistry", "isActiveRecorder", [f.org_id, f.chain_key], bloc)), "isActiveRecorder relu vrai"),
    },
  });
  return { result: "reussi", outputs: { transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, capture: r.capture, is_active_recorder: false } };
}

// --- manifeste-essai --------------------------------------------------------

async function cmdManifesteEssai(ctx) {
  const o = ctx.options;
  const { instance, client, m } = await preparer(ctx);
  if (!estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, "manifeste-essai n'est admis que sur le réseau de développement (EX-7.3)");
  const d = lireDossier(exigerOption(o, "dossier"));
  const keyId = exigerOption(o, "key-id");
  const rec = d.recorders.find((r) => r.key_id === keyId);
  if (!rec) throw new Arret("usage", null, `clé ${keyId} absente du dossier`);
  const ed = graineEd25519(exigerOption(o, "graine"), instance);
  if (ed.clePublique !== rec.public_key) throw new Arret("compte_inattendu", null, `la graine donne la clé publique ${ed.clePublique}, pas celle de ${keyId} (${rec.public_key})`);
  const rep = path.resolve(exigerOption(o, "sortie"));
  if (fs.existsSync(rep) && fs.readdirSync(rep).length) throw new Arret("usage", null, `${rep} n'est pas vide`);
  const n = o.evenements === undefined ? 3 : Number(o.evenements);
  if (!Number.isInteger(n) || n < 0 || n > 1000) throw new Arret("usage", null, "--evenements : entier de 0 à 1000");
  const precedente = await periodePrecedente(client, adressesContrats(m).period_registry, d.organisation.org_id, rec.journal_id);
  let periodStart;
  let firstSeq;
  let prev = C.HACHAGE_NUL;
  if (!precedente) {
    const t = Math.floor(Date.now() / 1000);
    periodStart = t - (t % 3600) - 3600;
    firstSeq = 1;
  } else {
    periodStart = Number(precedente.period_end);
    firstSeq = Number(BigInt(precedente.last_seq) + 1n);
    prev = precedente.period_hash;
  }
  const nonce = "0x" + randomBytes(32).toString("hex");
  const hashes = Array.from({ length: n }, (_, i) => sha256(Buffer.from(`noortrace/essai/ct4/evenement/${d.organisation.org_id}/${firstSeq + i}/${nonce}`, "utf8")));
  const manifeste = construireManifeste({ org_id: d.organisation.org_id, journal_id: rec.journal_id, period_start: periodStart, first_seq: firstSeq, hashes, prev_period_hash: prev, recorder_key_id: keyId, nonce, generated_at: maintenant() });
  const sig = signerManifeste(manifeste, ed.clePrivee);
  fs.mkdirSync(rep, { recursive: true });
  ecrireSynchronise(path.join(rep, "manifeste.json"), texteJSON(manifeste));
  ecrireSynchronise(path.join(rep, "manifeste.sig"), texteJSON(sig));
  const periodHash = hachageManifeste(manifeste);
  const e = C.empreinteAncre({ org_id: manifeste.org_id, journal_id: manifeste.journal_id, period_hash: periodHash });
  return { result: "reussi", outputs: { period_hash: periodHash, fingerprint: e.fingerprint, period_start: manifeste.period_start, period_end: manifeste.period_end, first_seq: manifeste.first_seq, last_seq: manifeste.last_seq, root: manifeste.root, files: [path.join(rep, "manifeste.json"), path.join(rep, "manifeste.sig")] } };
}

// --- ancrer -----------------------------------------------------------------

function cleDuManifeste(o, d, manifeste) {
  if (o["cle-ed25519"]) return String(o["cle-ed25519"]).toLowerCase();
  if (!d) throw new Arret("usage", null, "--dossier (ou --cle-ed25519) est obligatoire : il donne la clé publique du manifeste (OP-9)");
  const r = d.recorders.find((x) => x.key_id === manifeste.recorder_key_id);
  if (!r) throw new Arret("cle_chaine_non_inscrite", "OP-9", `clé du manifeste ${manifeste.recorder_key_id} absente du dossier`);
  return r.public_key;
}

/** Étape premiere_ancre ou premiere_cloture d'un journal, encore à faire ou déjà faite pour ce periodHash. */
function etapePremiere(d, step, manifeste, periodHash) {
  if (!d) return null;
  const j = d.journals.find((x) => x.journal_id === manifeste.journal_id);
  return d.steps.find((s) => s.step === step && (s.subject === periodHash || (j && s.subject === j.name && s.state === "a_faire"))) ?? null;
}

async function cmdAncrer(ctx) {
  const o = ctx.options;
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const manifeste = lireJSONFichier(exigerOption(o, "manifeste"));
  const d = o.dossier ? lireDossier(o.dossier) : null;
  const c = adressesContrats(m);
  const cle = cleSecp(exigerOption(o, "cle-chaine"), instance, { nom: "--cle-chaine" });
  const emetteur = adresseCle(cle);
  const periodHash = hachageManifeste(manifeste);
  const ed = cleDuManifeste(o, d, manifeste);
  let empreinte;
  let digest;
  await ctx.op("OP-6", async () => {
    empreinte = C.empreinteAncre({ org_id: manifeste.org_id, journal_id: manifeste.journal_id, period_hash: periodHash }).fingerprint;
    const calc = C.condenseAncre({ chain_id: m.evm_chain_id, contract: c.attestation_registry, fingerprint: empreinte, doc_type: C.DOC_TYPE_PERIODE });
    const duContrat = String(await client.vue(c.attestation_registry, "AttestationRegistry", "anchorDigest", [empreinte, C.DOC_TYPE_PERIODE])).toLowerCase();
    if (duContrat !== calc.digest) throw new Arret("condense_different", "OP-6", `anchorDigest du contrat ${duContrat} ≠ ${calc.digest}`);
    digest = calc.digest;
  });
  const e = etapePremiere(d, "premiere_ancre", manifeste, periodHash);
  const ecrire = () => {
    completerResultat(d, sansCapture ? null : rep);
    ecrireDossier(path.resolve(o.dossier), d);
  };
  // EX-7.16 : une étape envoyee ou incluse se reprend par la capture de sa transaction, jamais par un renvoi.
  if (e && d && (e.state === "envoyee" || e.state === "incluse")) {
    await reprendreEtape(ctx, e, { instance, client, repertoire: rep, sansCapture, role: "ancre", contrat: c.attestation_registry, logIndex: 0, ecrire });
    return { result: "deja_fait", outputs: { fingerprint: empreinte, issuer: emetteur, transaction_hash: e.transaction_hash, block_number: e.block_number, capture: e.capture } };
  }
  let deja = null;
  await ctx.op("OP-9", async () => {
    if (!(await client.vue(c.recorder_registry, "RecorderRegistry", "isActiveRecorder", [manifeste.org_id, emetteur]))) throw new Arret("cle_chaine_non_inscrite", "OP-9", `clé de chaîne ${emetteur} non inscrite ou révoquée chez ${manifeste.org_id} (EX-7.11)`);
    const parCle = await client.vue(c.recorder_registry, "RecorderRegistry", "recorderByPubKey", [manifeste.org_id, ed]);
    if (parCle.chainKey.toLowerCase() !== emetteur) throw new Arret("cle_chaine_non_inscrite", "OP-9", `la clé du manifeste ${manifeste.recorder_key_id} est inscrite sous ${parCle.chainKey.toLowerCase()}, pas sous ${emetteur}`);
    if (await client.vue(c.attestation_registry, "AttestationRegistry", "isAnchored", [empreinte])) {
      const l = await client.vue(c.attestation_registry, "AttestationRegistry", "lookup", [empreinte]);
      if (l.issuer.toLowerCase() === emetteur && l.docType.toLowerCase() === C.DOC_TYPE_PERIODE) deja = l;
      else throw new Arret("empreinte_squattee", "OP-9", `empreinte ${empreinte} déjà ancrée par ${l.issuer.toLowerCase()} : ne pas réessayer, signaler (8.3, EX-8.6)`);
    }
  });
  if (deja) return { result: "deja_fait", outputs: { fingerprint: empreinte, issuer: emetteur, transaction_hash: e?.transaction_hash ?? null, block_number: e?.block_number ?? null, capture: e?.capture ?? null } };
  const sig = C.signerCondense(cle.privateKey, digest);
  await verifierExpediteur(ctx, { client, instance, from: emetteur, repertoire: rep });
  const r = await envoyer(ctx, {
    instance,
    client,
    cle,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "appel",
      to: c.attestation_registry,
      data: C.donneesAppel("anchor", { fingerprint: empreinte, doc_type: C.DOC_TYPE_PERIODE, issuer: emetteur, signature: sig }),
      role: "ancre",
      contrat: c.attestation_registry,
      logIndex: 0,
      ...(e && d && e.state === "a_faire" ? suiviEtape(e, ecrire, { sujet: periodHash }) : {}),
      evenement: async (recu) => {
        const ev = journaux(recu, c.attestation_registry, "AttestationRegistry").filter((x) => x.name === "Anchored");
        exigerOP11(ev.length === 1 && ev[0].args[0] === empreinte && ev[0].args[1].toLowerCase() === emetteur && ev[0].args[2] === C.DOC_TYPE_PERIODE, "Anchored absent ou différent");
      },
      relecture: async (bloc) => {
        const l = await client.vue(c.attestation_registry, "AttestationRegistry", "lookup", [empreinte], bloc);
        exigerOP12(l.issuer.toLowerCase() === emetteur && l.docType.toLowerCase() === C.DOC_TYPE_PERIODE, "lookup relu différent");
      },
    },
  });
  if (e && d) {
    e.subject = periodHash;
    majEtape(e, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture });
    ecrire();
  }
  return { result: "reussi", outputs: { transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, fingerprint: empreinte, capture: r.capture, retention: r.marge } };
}

// --- clore ------------------------------------------------------------------

async function cmdClore(ctx) {
  const o = ctx.options;
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const demande = lireJSONFichier(exigerOption(o, "demande"));
  const manifeste = lireJSONFichier(exigerOption(o, "manifeste"));
  const d = o.dossier ? lireDossier(o.dossier) : null;
  const c = adressesContrats(m);
  if (!o.relayeur && !o.expediteur && !o["cle-chaine"]) throw new Arret("usage", null, "--cle-chaine (ou --relayeur) est obligatoire");
  const exp = expediteur(ctx, instance, { defautRef: o["cle-chaine"] });
  await verifierRelayeur(ctx, m, exp);
  const meta = demande.fields?.period_meta;
  await verifierDemandeEnLigne(ctx, { client, demande, m, attendus: { operation: "cloture", contract: c.period_registry, vue: () => client.vue(c.period_registry, "PeriodRegistry", "periodDigest", [tupleEthers(meta)]) } });
  if (!egalJSON(meta, C.metaDuManifeste(manifeste, meta.uri))) throw new Arret("condense_different", "OP-6", "le PeriodMeta de la demande n'est pas celui du manifeste (CT-1 §10.4)");
  const periodHash = meta.period_hash;
  const ed = cleDuManifeste(o, d, manifeste);
  const e = etapePremiere(d, "premiere_cloture", manifeste, periodHash);
  const ecrire = () => {
    completerResultat(d, sansCapture ? null : rep);
    ecrireDossier(path.resolve(o.dossier), d);
  };
  // EX-7.16 : une étape envoyee ou incluse se reprend par la capture de sa transaction, jamais par un renvoi.
  if (e && d && (e.state === "envoyee" || e.state === "incluse")) {
    await reprendreEtape(ctx, e, { instance, client, repertoire: rep, sansCapture, role: "cloture", contrat: c.period_registry, logIndex: 0, ecrire });
    return { result: "deja_fait", outputs: { period_hash: periodHash, transaction_hash: e.transaction_hash, block_number: e.block_number, capture: e.capture } };
  }
  let deja = false;
  await ctx.op("OP-10", async () => {
    const precedente = await periodePrecedente(client, c.period_registry, meta.org_id, meta.journal_id);
    if (await client.vue(c.period_registry, "PeriodRegistry", "isKnown", [meta.org_id, periodHash])) {
      if (precedente && precedente.period_hash === periodHash) {
        deja = true;
        return;
      }
      throw new Arret("doublon", "OP-10", `periodHash ${periodHash} déjà enregistré et qui n'est pas la dernière période du journal`);
    }
    const r = C.verifier("RG-5", () => C.verifierChampsCloture(meta, { precedente, ...contexteCloture(d, meta) }));
    if (r.status !== "reussi") throw new Arret(r.code, "OP-10", r.detail);
    const empreinte = C.empreinteAncre({ org_id: meta.org_id, journal_id: meta.journal_id, period_hash: periodHash }).fingerprint;
    const l = await client.vue(c.attestation_registry, "AttestationRegistry", "lookup", [empreinte]);
    const cleChaine = (await client.vue(c.recorder_registry, "RecorderRegistry", "recorderByPubKey", [meta.org_id, ed])).chainKey.toLowerCase();
    if (l.issuer === "0x0000000000000000000000000000000000000000") throw new Arret("ancre_manquante", "OP-10", `ancre de la période ${empreinte} absente : ancrer d'abord (EX-8.4)`);
    if (l.issuer.toLowerCase() !== cleChaine || (!exp.relayeur && !o.expediteur && l.issuer.toLowerCase() !== adresseCle(exp.cle))) throw new Arret("ancre_manquante", "OP-10", `ancre émise par ${l.issuer.toLowerCase()}, pas par la clé de chaîne qui relaie (EX-8.4)`);
  });
  if (deja) return { result: "deja_fait", outputs: { period_hash: periodHash, transaction_hash: e?.transaction_hash ?? null, block_number: e?.block_number ?? null, capture: e?.capture ?? null } };
  const set = String(await client.vue(c.curator_set_registry, "CuratorSetRegistry", "curatorSetOf", [meta.org_id])).toLowerCase();
  const sigs = await signaturesAuSeuil(ctx, { client, demande, set });
  await verifierExpediteur(ctx, { client, instance, from: adresseCle(exp.cle), repertoire: rep });
  // EX-8.19 : la demande relayée est copiée dans --captures avant l'envoi (demande-cloture-<periodHash>.json).
  const fCopie = path.join(rep, `demande-cloture-${periodHash}.json`);
  if (!fs.existsSync(fCopie)) ecrireSynchronise(fCopie, texteJSON(demande));
  let periodId = null;
  const r = await envoyer(ctx, {
    instance,
    client,
    cle: exp.cle,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "appel",
      to: c.period_registry,
      data: C.donneesAppel("submitPeriod", { period_meta: meta, signatures: sigs }),
      role: "cloture",
      contrat: c.period_registry,
      logIndex: 0,
      ...(e && d && e.state === "a_faire" ? suiviEtape(e, ecrire, { sujet: periodHash }) : {}),
      evenement: async (recu) => {
        const ev = journaux(recu, c.period_registry, "PeriodRegistry").filter((x) => x.name === "PeriodSubmitted");
        exigerOP11(ev.length === 1 && ev[0].args[1] === periodHash && ev[0].args[2] === meta.org_id && ev[0].args[3] === meta.journal_id && ev[0].args[4] === meta.root && ev[0].args[10].toLowerCase() === adresseCle(exp.cle), "PeriodSubmitted absent ou différent des valeurs envoyées");
        periodId = ev[0].args[0].toString();
      },
      relecture: async (bloc) => {
        const p = await periodePrecedente(client, c.period_registry, meta.org_id, meta.journal_id, bloc);
        exigerOP12(p && p.period_hash === periodHash && p.id === periodId, "getPeriod(latestPeriodOf) relu différent");
      },
    },
  });
  if (e && d) {
    e.subject = periodHash;
    majEtape(e, { state: r.capture ? "capturee" : "incluse", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture });
    ecrire();
  }
  return { result: "reussi", outputs: { transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, period_id: periodId, capture: r.capture, retention: r.marge, relayed_request: fCopie } };
}

// --- administrer-jeu --------------------------------------------------------

async function cmdAdministrerJeu(ctx) {
  const o = ctx.options;
  const confirmationSha256 = confirmationHorsBande(o);
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const demande = lireJSONFichier(exigerOption(o, "demande"));
  if (!o.relayeur && !o.expediteur) throw new Arret("usage", null, "--relayeur ou --expediteur est obligatoire");
  const exp = expediteur(ctx, instance, {});
  await verifierRelayeur(ctx, m, exp);
  const set = demande.contract;
  const f = demande.fields ?? {};
  await verifierDemandeEnLigne(ctx, { client, demande, m, attendus: { operation: "administration_jeu", contract: set, vue: () => client.vue(set, "CuratorSet", "adminOpDigest", [C.keccakTexte(f.op), f.arg, f.nonce]) } });
  await ctx.op("OP-5", async () => {
    const nonce = (await client.vue(set, "CuratorSet", "opNonce")).toString();
    if (nonce !== f.nonce) throw new Arret("pas_administrateur", "OP-5", `nonce de la demande ${f.nonce} ≠ opNonce() ${nonce} : refaire la demande`);
    const attendu = f.op === "CuratorSet.acceptAdmin" ? String(await client.vue(set, "CuratorSet", "pendingAdmin")).toLowerCase() : String(await client.vue(set, "CuratorSet", "admin")).toLowerCase();
    if (demande.signatures.length !== 1 || demande.signatures[0].signer !== attendu) throw new Arret("pas_administrateur", "OP-5", `signataire ${demande.signatures[0]?.signer} ≠ ${f.op === "CuratorSet.acceptAdmin" ? "pendingAdmin()" : "admin()"} ${attendu}`);
  });
  await ctx.op("OP-7", async () => {
    const r = C.verifier("RG-12", () => C.verifierSignature({ digest: demande.digest, signature: demande.signatures[0] }));
    if (r.status !== "reussi") throw new Arret("signature_non_canonique", "OP-7", r.detail);
  });
  const valeur = OPERATION_VALEUR(f);
  const { fonction, args } = C.appelOperationJeu(f.op, valeur, f.nonce, demande.signatures[0]);
  await verifierExpediteur(ctx, { client, instance, from: adresseCle(exp.cle), repertoire: rep });
  const r = await envoyer(ctx, {
    instance,
    client,
    cle: exp.cle,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "appel",
      to: set,
      data: C.donneesAppel(fonction, args),
      role: "administration_jeu",
      contrat: set,
      logIndex: 0,
      evenement: async (recu) => {
        const ev = journaux(recu, set, "CuratorSet").filter((x) => x.name === "AdminOpRelayed");
        exigerOP11(ev.length === 1 && ev[0].args[0] === C.keccakTexte(f.op) && ev[0].args[2].toString() === f.nonce && ev[0].args[1].toLowerCase() === adresseCle(exp.cle), "AdminOpRelayed absent ou différent");
      },
      relecture: async (bloc) => {
        exigerOP12((await client.vue(set, "CuratorSet", "opNonce", [], bloc)).toString() === String(BigInt(f.nonce) + 1n), "opNonce relu différent");
        if (f.op === "CuratorSet.addCurator") exigerOP12(await client.vue(set, "CuratorSet", "isCurator", [valeur], bloc), "isCurator relu faux");
        if (f.op === "CuratorSet.removeCurator") exigerOP12(!(await client.vue(set, "CuratorSet", "isCurator", [valeur], bloc)), "isCurator relu vrai");
        if (f.op === "CuratorSet.setThreshold") exigerOP12((await client.vue(set, "CuratorSet", "getThreshold", [], bloc)).toString() === String(valeur), "getThreshold relu différent");
        if (f.op === "CuratorSet.proposeAdmin") exigerOP12(String(await client.vue(set, "CuratorSet", "pendingAdmin", [], bloc)).toLowerCase() === valeur, "pendingAdmin relu différent");
      },
    },
  });
  return { result: "reussi", outputs: { operation: f.op, confirmation_sha256: confirmationSha256, transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, capture: r.capture } };
}

function OPERATION_VALEUR(f) {
  const d = C.OPERATIONS_JEU[f.op];
  if (d.argument === "adresse") return "0x" + f.arg.slice(26);
  if (d.argument === "entier") return BigInt(f.arg).toString();
  return null;
}

// --- reassigner -------------------------------------------------------------

/** Code d'exécution sans son suffixe de métadonnées CBOR (dont la longueur tient dans les deux derniers octets), en minuscules ; null si la forme n'est pas celle d'un code. */
function sansMetadonnees(hex) {
  const h = String(hex ?? "").toLowerCase();
  if (!/^0x([0-9a-f]{2})+$/.test(h) || h.length < 2 + 4) return null;
  const n = parseInt(h.slice(-4), 16);
  const coupe = h.length - 2 * (n + 2);
  if (!Number.isFinite(n) || coupe <= 2) return null;
  return h.slice(0, coupe);
}

/** Les deux codes sont égaux hors suffixe de métadonnées. */
function memeCodeHorsMetadonnees(code, attendu) {
  const a = sansMetadonnees(code);
  const b = sansMetadonnees(attendu);
  return a !== null && b !== null && a === b;
}

async function cmdReassigner(ctx) {
  const o = ctx.options;
  const { instance, client, sansCapture, m } = await preparer(ctx);
  const rep = capturesDe(o);
  const orgId = String(exigerOption(o, "org-id")).toLowerCase();
  if (String(exigerOption(o, "confirmer")).toLowerCase() !== orgId) throw new Arret("usage", null, "--confirmer doit répéter l'org_id réassigné (EX-8.10)");
  // EX-8.10 : la demande écrite du client, consignée ; son SHA-256 va dans outputs.request_sha256.
  const demandeEcrite = lireOctets(exigerOption(o, "demande"));
  if (!demandeEcrite.length) throw new Arret("entree_illisible", null, "--demande : la demande écrite du client est vide (EX-8.10)");
  const requestSha256 = sha256(demandeEcrite);
  const nouveau = C.adresseMinuscule(exigerOption(o, "jeu"));
  const adm = comptesExploitant(o, instance, ["administrateur_registre"]).administrateur_registre;
  const csr = adressesContrats(m).curator_set_registry;
  let precedent;
  let lectures = null;
  await ctx.op("OP-5", async () => {
    const a = C.compteDuRole(m, "administrateur_registre");
    if (!a || a.address !== adresseCle(adm)) throw new Arret("compte_inattendu", "OP-5", `administrateur ${adresseCle(adm)} ≠ compte de rôle ${a?.address}`);
    const admin = String(await client.vue(csr, "CuratorSetRegistry", "admin")).toLowerCase();
    if (admin !== adresseCle(adm)) throw new Arret("pas_administrateur", "OP-5", `CuratorSetRegistry.admin() = ${admin}`);
    precedent = String(await client.vue(csr, "CuratorSetRegistry", "curatorSetOf", [orgId])).toLowerCase();
    if (precedent === C.ADRESSE_NULLE) throw new Arret("organisation_inconnue", "OP-5", `organisation ${orgId} sans jeu : l'inscription suit la section 7`);
    const code = await client.appel("eth_getCode", [nouveau, "latest"]);
    if (!code || code === "0x") throw new Arret("code_absent", "OP-5", `aucun code à ${nouveau}`);
    if (precedent === nouveau) return;
    // Le nouveau jeu est reconnu à son code, pas à ses réponses : code déployé de l'artefact CuratorSet, hors suffixe de métadonnées (CT-4 EX-8.21).
    if (!memeCodeHorsMetadonnees(String(code), artefact("CuratorSet").deployedBytecode)) throw new Arret("jeu_invalide", "OP-5", `${nouveau} : le code déployé n'est pas celui de l'artefact CuratorSet (hors suffixe de métadonnées) : un contrat qui répond comme un jeu n'en est pas un (EX-8.10)`);
    // Le nouveau jeu répond comme un CuratorSet (setCuratorSet accepterait toute adresse non nulle, EX-8.10).
    let adminNouveau;
    let seuil;
    let membres;
    try {
      adminNouveau = String(await client.vue(nouveau, "CuratorSet", "admin")).toLowerCase();
      seuil = Number(await client.vue(nouveau, "CuratorSet", "getThreshold"));
      membres = Number(await client.vue(nouveau, "CuratorSet", "getCuratorCount"));
    } catch (err) {
      throw new Arret("jeu_invalide", "OP-5", `${nouveau} ne répond pas comme un CuratorSet (admin, getThreshold, getCuratorCount) : ${err.message} (EX-8.10)`);
    }
    if (!(seuil >= 1 && membres >= seuil)) throw new Arret("jeu_invalide", "OP-5", `${nouveau} : seuil ${seuil}, membres ${membres} (EX-8.10)`);
    let adminPrecedent = null;
    try {
      adminPrecedent = String(await client.vue(precedent, "CuratorSet", "admin")).toLowerCase();
    } catch {
      adminPrecedent = null;
    }
    if (!o["changement-administrateur"] && adminNouveau !== adminPrecedent) throw new Arret("jeu_invalide", "OP-5", `admin() du nouveau jeu ${adminNouveau} ≠ admin() du jeu précédent ${adminPrecedent ?? "illisible"} : --changement-administrateur avec la demande consignée selon CT-7 (EX-8.10)`);
    lectures = { admin: adminNouveau, threshold: seuil, curators: membres, previous_admin: adminPrecedent, admin_change: Boolean(o["changement-administrateur"]) };
  });
  if (precedent === nouveau) return { result: "deja_fait", outputs: { org_id: orgId, curator_set: nouveau, request_sha256: requestSha256 } };
  await verifierExpediteur(ctx, { client, instance, from: adresseCle(adm), repertoire: rep });
  const r = await envoyer(ctx, {
    instance,
    client,
    cle: adm,
    repertoire: rep,
    sansCapture,
    delai: delaiDe(o),
    appel: {
      objet: "appel",
      to: csr,
      data: C.donneesAppel("setCuratorSet", { org_id: orgId, curator_set: nouveau }),
      role: "reassignation",
      contrat: csr,
      logIndex: 0,
      evenement: async (recu) => {
        const ev = journaux(recu, csr, "CuratorSetRegistry").filter((x) => x.name === "CuratorSetAssigned");
        exigerOP11(ev.length === 1 && ev[0].args[0] === orgId && ev[0].args[1].toLowerCase() === nouveau && ev[0].args[2].toLowerCase() === precedent, "CuratorSetAssigned(orgId, nouveau, précédent) absent ou différent");
      },
      relecture: async (bloc) => exigerOP12(String(await client.vue(csr, "CuratorSetRegistry", "curatorSetOf", [orgId], bloc)).toLowerCase() === nouveau, "curatorSetOf relu différent"),
    },
  });
  return { result: "reussi", outputs: { org_id: orgId, previous: precedent, curator_set: nouveau, new_set: lectures, request_sha256: requestSha256, transaction_hash: r.transaction_hash, block_number: r.block_number, gas_used: r.gas_used, cost_wei: r.cost_wei, capture: r.capture } };
}

// --- capturer ---------------------------------------------------------------

/** Rôle et contrat d'une transaction déduits de ses données (sélecteur) et de son reçu. */
function roleDeTransaction(tx, recu) {
  if (tx.to === null) {
    let estJeu = false;
    try {
      estJeu = tx.data.startsWith(artefact("CuratorSet").bytecode.toLowerCase());
    } catch {
      estJeu = false;
    }
    return { role: estJeu ? "jeu_approbateurs" : "deploiement", contrat: String(recu.contractAddress).toLowerCase(), logIndex: null };
  }
  if (tx.data === "0x") return { role: "approvisionnement", contrat: null, logIndex: null };
  const sel = tx.data.slice(0, 10);
  const par = Object.entries(C.SELECTEURS).find(([, s]) => s === sel)?.[0];
  const role = { anchor: "ancre", submitPeriod: "cloture", registerRecorder: "inscription", revokeRecorder: "revocation", addCuratorSigned: "administration_jeu", removeCuratorSigned: "administration_jeu", setThresholdSigned: "administration_jeu", proposeAdminSigned: "administration_jeu", acceptAdminSigned: "administration_jeu" }[par];
  if (role) return { role, contrat: tx.to, logIndex: 0 };
  if (par === "setCuratorSet") {
    const j = recu.logs.find((x) => x.topics[0] === C.EVENEMENTS.CuratorSetAssigned.topic);
    return { role: j && BigInt(j.topics[3]) !== 0n ? "reassignation" : "assignation", contrat: tx.to, logIndex: 0 };
  }
  throw new Arret("usage", null, `rôle de la transaction non déductible (sélecteur ${sel}) : donner --role`);
}

/**
 * EX-7.29 (révision 0.7) : avec --dossier, une transaction qu'aucune étape ne
 * porte et qui accomplit une étape `echec` avec les valeurs de cette étape
 * (l'événement qu'OP-11 attend pour l'étape, émis par son contrat) est la
 * transaction établie par l'exploitant ; rend `{ etape, contrat, relecture }`
 * (OP-12 sur les valeurs de l'étape, à la hauteur du bloc) ou null. La
 * commande ne devine rien d'autre : sans telle étape, le dossier ne change pas.
 * L'approvisionnement n'a pas d'événement : sa reprise est celle
 * d'`inscrire-client` (solde au moins P_k, étape `faite`).
 */
function etapeEchecAccomplie(o, client, m, role, recu, rep) {
  if (!o.dossier) return null;
  const d = lireDossier(path.resolve(o.dossier));
  const c = adressesContrats(m);
  const orgId = d.organisation.org_id;
  for (const e of d.steps) {
    if (e.state !== "echec" || ROLE_CAPTURE_ETAPE[e.step] !== role) continue;
    if (role === "inscription") {
      const rec = d.recorders.find((r) => r.key_id === e.subject);
      if (!rec) continue;
      const ev = journaux(recu, c.recorder_registry, "RecorderRegistry").filter((x) => x.name === "RecorderRegistered");
      if (ev.length === 1 && ev[0].args[0] === orgId && ev[0].args[1].toLowerCase() === rec.chain_key && ev[0].args[2] === rec.journal_id && ev[0].args[3] === rec.public_key) {
        return {
          etape: e, contrat: c.recorder_registry,
          relecture: async (bloc) => {
            exigerOP12(await client.vue(c.recorder_registry, "RecorderRegistry", "isActiveRecorder", [orgId, rec.chain_key], bloc), "isActiveRecorder relu faux");
            exigerOP12((await client.vue(c.recorder_registry, "RecorderRegistry", "recorderByPubKey", [orgId, rec.public_key], bloc)).chainKey.toLowerCase() === rec.chain_key, "recorderByPubKey relu différent");
          },
        };
      }
    } else if (role === "jeu_approbateurs") {
      const cree = recu.contractAddress ? String(recu.contractAddress).toLowerCase() : null;
      if (!cree) continue;
      const ev = journaux(recu, cree, "CuratorSet");
      const ajoutes = ev.filter((x) => x.name === "CuratorAdded").map((x) => x.args[0].toLowerCase()).sort();
      if (ev.some((x) => x.name === "AdminAccepted" && BigInt(x.args[0]) === 0n && x.args[1].toLowerCase() === d.approvers.set_admin) && egalJSON(ajoutes, [...d.approvers.members].sort()) && ev.some((x) => x.name === "ThresholdUpdated" && Number(x.args[0]) === d.approvers.threshold)) {
        return {
          etape: e, contrat: cree,
          relecture: async (bloc) => {
            exigerOP12(Number(await client.vue(cree, "CuratorSet", "getThreshold", [], bloc)) === d.approvers.threshold, "getThreshold relu différent");
            exigerOP12(Number(await client.vue(cree, "CuratorSet", "getCuratorCount", [], bloc)) === d.approvers.members.length, "getCuratorCount relu différent");
            for (const a of d.approvers.members) exigerOP12(await client.vue(cree, "CuratorSet", "isCurator", [a], bloc), `isCurator(${a}) relu faux`);
            exigerOP12(String(await client.vue(cree, "CuratorSet", "admin", [], bloc)).toLowerCase() === d.approvers.set_admin, "admin relu différent de la clé de gouvernance");
          },
        };
      }
    } else if (role === "assignation") {
      const set = curatorSetDuDossier(d, rep);
      const ev = journaux(recu, c.curator_set_registry, "CuratorSetRegistry").filter((x) => x.name === "CuratorSetAssigned");
      if (set && ev.length === 1 && ev[0].args[0] === orgId && ev[0].args[1].toLowerCase() === set && ev[0].args[2].toLowerCase() === C.ADRESSE_NULLE) {
        return {
          etape: e, contrat: c.curator_set_registry,
          relecture: async (bloc) => exigerOP12(String(await client.vue(c.curator_set_registry, "CuratorSetRegistry", "curatorSetOf", [orgId], bloc)).toLowerCase() === set, "curatorSetOf relu différent"),
        };
      }
    } else if (role === "ancre") {
      const ev = journaux(recu, c.attestation_registry, "AttestationRegistry").filter((x) => x.name === "Anchored");
      const empreintes = d.journals.map((j) => C.empreinteAncre({ org_id: orgId, journal_id: j.journal_id, period_hash: e.subject }).fingerprint);
      const cles = d.recorders.map((r) => r.chain_key);
      if (ev.length === 1 && empreintes.includes(ev[0].args[0]) && cles.includes(ev[0].args[1].toLowerCase()) && ev[0].args[2] === C.DOC_TYPE_PERIODE) {
        const empreinte = ev[0].args[0];
        const emetteur = ev[0].args[1].toLowerCase();
        return {
          etape: e, contrat: c.attestation_registry,
          relecture: async (bloc) => {
            const l = await client.vue(c.attestation_registry, "AttestationRegistry", "lookup", [empreinte], bloc);
            exigerOP12(l.issuer.toLowerCase() === emetteur && l.docType.toLowerCase() === C.DOC_TYPE_PERIODE, "lookup relu différent");
          },
        };
      }
    } else if (role === "cloture") {
      const ev = journaux(recu, c.period_registry, "PeriodRegistry").filter((x) => x.name === "PeriodSubmitted");
      if (ev.length === 1 && ev[0].args[1] === e.subject && ev[0].args[2] === orgId && d.journals.some((j) => j.journal_id === ev[0].args[3])) {
        const journalId = ev[0].args[3];
        const periodId = ev[0].args[0].toString();
        return {
          etape: e, contrat: c.period_registry,
          relecture: async (bloc) => {
            const p = await periodePrecedente(client, c.period_registry, orgId, journalId, bloc);
            exigerOP12(p && p.period_hash === e.subject && p.id === periodId, "getPeriod(latestPeriodOf) relu différent");
          },
        };
      }
    }
  }
  return null;
}

/** Avec --dossier : l'étape dont transaction_hash est l'un de `hachages` passe à capturee (EX-7.16, 8.6). */
function majDossierCapture(o, hachages, r, contrat, { accomplie = null } = {}) {
  if (!o.dossier) return null;
  const f = path.resolve(o.dossier);
  const d = lireDossier(f);
  // EX-7.29 : l'étape `echec` accomplie par cette transaction (même étape, relue dans le dossier à jour).
  const e = d.steps.find((s) => s.transaction_hash && hachages.includes(s.transaction_hash))
    ?? (accomplie ? d.steps.find((s) => s.step === accomplie.etape.step && s.subject === accomplie.etape.subject && s.state === "echec") ?? null : null);
  if (!e) return null;
  majEtape(e, { state: "capturee", transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, capture: r.capture, contract: e.step === "jeu_approbateurs" ? e.contract ?? contrat ?? null : undefined });
  completerResultat(d, path.resolve(exigerOption(o, "captures")));
  ecrireDossier(f, d);
  return { step: e.step, subject: e.subject, state: e.state };
}

async function cmdCapturer(ctx) {
  const o = ctx.options;
  const { instance, client, m } = await preparer(ctx);
  if (o["sans-capture"]) throw new Arret("usage", null, "capturer n'admet pas --sans-capture");
  const rep = capturesDe(o);
  if (o.role !== undefined && !C.ROLES_CAPTURE.includes(o.role)) throw new Arret("usage", null, `--role : ${C.ROLES_CAPTURE.join(", ")}`);
  const contratOption = o.contrat ? C.adresseMinuscule(o.contrat) : null;
  if (o.envoi) {
    const fEnvoi = path.resolve(o.envoi);
    const envoi = lireJSONFichier(fEnvoi);
    const e = conforme(envoi, C.ID_SCHEMA_OPERATIONS, "#/$defs/envoi");
    if (e.length) throw new Arret("entree_illisible", null, `envoi non conforme : ${e[0].chemin} : ${e[0].message}`);
    let tx;
    try {
      tx = C.decoderTransaction(envoi.raw_transaction);
    } catch (err) {
      throw new Arret("entree_illisible", null, `raw_transaction de l'envoi indécodable : ${err.message}`);
    }
    if (tx.transaction_hash !== envoi.transaction_hash) throw new Arret("entree_illisible", null, `transaction_hash de l'envoi ${envoi.transaction_hash} ≠ hachage des octets signés ${tx.transaction_hash}`);
    // --role et --contrat priment ; sans eux, rôle et contrat sont déduits de la transaction et du reçu (8.6).
    const appel = { role: o.role ?? null, contrat: contratOption, logIndex: null };
    if (appel.role) appel.logIndex = C.EVENEMENT_DU_ROLE[appel.role] ? 0 : null;
    appel.evenement = async (recu) => {
      const deduit = appel.role && (appel.contrat || appel.role === "approvisionnement") ? null : roleDeTransaction(tx, recu);
      const role = appel.role ?? deduit.role;
      const contrat = appel.contrat ?? deduit?.contrat ?? null;
      const ev = C.EVENEMENT_DU_ROLE[role];
      if (ev) exigerOP11(recu.logs.some((j) => j.address.toLowerCase() === contrat && j.topics[0] === C.EVENEMENTS[ev].topic), `${ev} absent du reçu`);
    };
    if (o.remplacer) {
      if (o.renvoyer) throw new Arret("usage", null, "--renvoyer et --remplacer s'excluent (8.6)");
      // EX-8.16 : remplacement seulement si la transaction est inconnue de chaque point ; un point injoignable compte comme un refus.
      for (const url of client.urls) {
        let t;
        try {
          t = await client.appel("eth_getTransactionByHash", [envoi.transaction_hash], { url });
        } catch (err) {
          if (err instanceof ErreurRPC || (err instanceof Arret && err.code === "noeud_injoignable")) throw new Arret("noeud_injoignable", "OP-2", `${urlSansSecret(url)} : ${err.message} ; impossible de savoir si ${envoi.transaction_hash} y est connue, ce qui compte comme un refus : --remplacer refusé (EX-8.16)`);
          throw err;
        }
        if (t) throw new Arret("usage", null, `${envoi.transaction_hash} est connue de ${urlSansSecret(url)} : --renvoyer d'abord, jamais --remplacer (8.6)`);
      }
      const cle = cleSecp(exigerOption(o, "cle"), instance, { nom: "--cle" });
      if (adresseCle(cle) !== envoi.from) throw new Arret("compte_inattendu", null, `--cle ${adresseCle(cle)} n'est pas l'expéditeur ${envoi.from}`);
      const prix = BigInt(envoi.max_fee_per_gas);
      const valeur = BigInt(tx.value ?? 0);
      const objet = tx.to === null ? "deploiement" : tx.data === "0x" ? "approvisionnement" : "appel";
      // OP-3 au prix relevé, l'envoi remplacé n'étant pas compté parmi les envois sans issue.
      await verifierExpediteur(ctx, { client, instance, from: envoi.from, value: valeur, repertoire: rep, prix: C.fraisRemplacement(prix), sauf: envoi.transaction_hash });
      const r = await envoyer(ctx, { instance, client, cle, appel: { ...appel, objet, to: tx.to, data: tx.data, value: valeur, provision: null }, repertoire: rep, sansCapture: false, delai: delaiDe(o), remplace: { prix, hash: envoi.transaction_hash }, nonceImpose: BigInt(envoi.nonce) });
      return conclureCapture(ctx, r, { replaced: envoi.transaction_hash, dossier: majDossierCapture(o, [envoi.transaction_hash, r.transaction_hash], r, appel.contrat) });
    }
    const r = await attendreEtCapturer(ctx, { instance, client, envoi, fEnvoi, appel, repertoire: rep, sansCapture: false, delai: delaiDe(o), soumettre: Boolean(o.renvoyer) });
    return conclureCapture(ctx, r, { dossier: majDossierCapture(o, [envoi.transaction_hash], r, appel.contrat) });
  }
  const hash = String(exigerOption(o, "transaction")).toLowerCase();
  const role = exigerOption(o, "role");
  if (!C.ROLES_CAPTURE.includes(role)) throw new Arret("usage", null, `--role : ${C.ROLES_CAPTURE.join(", ")}`);
  const recu = await client.appel("eth_getTransactionReceipt", [hash]);
  if (!recu) throw new Arret("recu_absent", null, `aucun reçu pour ${hash}`, { result: "incertain" });
  const t = await client.appel("eth_getTransactionByHash", [hash]);
  if (!t) throw new Arret("recu_absent", null, `transaction ${hash} inconnue du point --rpc alors qu'un reçu existe`, { result: "incertain" });
  const contrat = contratOption ?? (role === "approvisionnement" ? null : t.to === null ? String(recu.contractAddress).toLowerCase() : String(t.to).toLowerCase());
  // EX-7.29 : une transaction qu'aucune étape du dossier ne porte peut accomplir une étape `echec` avec ses valeurs.
  const porteeParEtape = o.dossier ? lireDossier(path.resolve(o.dossier)).steps.some((x) => x.transaction_hash === hash) : true;
  const accomplie = !porteeParEtape && recu.status === "0x1" ? etapeEchecAccomplie(o, client, m, role, recu, rep) : null;
  await ctx.op("OP-11", async () => {
    if (recu.status !== "0x1") throw new Arret("transaction_annulee", "OP-11", `status ${recu.status}`, { result: "echoue" });
    const ev = C.EVENEMENT_DU_ROLE[role];
    if (ev) exigerOP11(recu.logs.some((j) => j.address.toLowerCase() === contrat && j.topics[0] === C.EVENEMENTS[ev].topic), `${ev} émis par ${contrat} absent du reçu`);
    if (role === "deploiement" || role === "jeu_approbateurs") {
      exigerOP11(t.to === null, "transaction de déploiement avec destinataire (RG-19)");
      exigerOP11(C.adresseCreation(t.from, BigInt(t.nonce)) === contrat && String(recu.contractAddress).toLowerCase() === contrat, `adresse créée ${recu.contractAddress} ≠ CREATE(${t.from}, ${BigInt(t.nonce)}) ou ≠ --contrat (RG-19)`);
      const dep = m.contracts.find((c) => c.address === contrat);
      if (dep && dep.nonce !== null) exigerOP11(t.from.toLowerCase() === dep.deployer && BigInt(t.nonce) === BigInt(dep.nonce), "transaction signée par un autre déployeur ou à un autre nonce que ceux du manifeste (RG-19)");
    }
  });
  const h = Number(BigInt(recu.blockNumber));
  ecrireIssue(rep, hash, { block_number: h, status: recu.status });
  const cap = await capturerTransaction(ctx, { instance, client, repertoire: rep, role, transactionHash: hash, contrat, logIndex: C.EVENEMENT_DU_ROLE[role] ? 0 : null, sending: lireEnvoi(rep, hash), hauteur: h });
  const r = { transaction_hash: hash, block_number: cap.index.block_number, block_hash: cap.index.block_hash, capture: cap.nom };
  // EX-7.29 : OP-12 sur les valeurs de l'étape accomplie, à la hauteur du bloc capturé, avant le passage à capturee.
  if (accomplie) await ctx.op("OP-12", async () => accomplie.relecture(C.quantiteRPC(h)));
  const dossier = majDossierCapture(o, [hash], r, accomplie?.contrat ?? contrat, { accomplie });
  return { result: "reussi", outputs: { capture: cap.nom, transaction_hash: hash, block_number: cap.index.block_number, block_hash: cap.index.block_hash, sha256: sha256(fs.readFileSync(path.join(rep, cap.nom))), retention: cap.marge, dossier } };
}

function conclureCapture(_ctx, r, complement = {}) {
  return { result: "reussi", outputs: { transaction_hash: r.transaction_hash, block_number: r.block_number, block_hash: r.block_hash, gas_used: r.gas_used, cost_wei: r.cost_wei, capture: r.capture, retention: r.marge, ...complement } };
}

// --- exporter ---------------------------------------------------------------

/**
 * Index de capture du répertoire : chaque `capture-*.json` lisible, conforme à
 * operations-registre-v0 et nommé selon CP-6 ; un fichier qui ne l'est pas est
 * écarté avec un avertissement, jamais une exception (CT-4 EX-8.4).
 */
function lireIndexCaptures(rep, ctx = null) {
  if (!fs.existsSync(rep)) throw new Arret("entree_illisible", null, `${rep} absent`);
  const out = [];
  for (const f of fs.readdirSync(rep).filter((x) => /^capture-\d+-\d+-[a-z_]+\.json$/.test(x)).sort()) {
    let index;
    try {
      index = JSON.parse(fs.readFileSync(path.join(rep, f), "utf8"));
    } catch (err) {
      ctx?.log(`avertissement : index ${f} illisible (${err.message}), écarté`);
      continue;
    }
    const e = conforme(index, C.ID_SCHEMA_OPERATIONS);
    if (e.length) {
      ctx?.log(`avertissement : index ${f} non conforme à operations-registre-v0 (${e[0].chemin} : ${e[0].message}), écarté`);
      continue;
    }
    if (f !== C.nomIndex(index.block_number, index.transaction_index, index.role)) {
      ctx?.log(`avertissement : ${f} n'est pas le nom de CP-6 de l'index qu'il porte, écarté`);
      continue;
    }
    out.push({ nom: f, index });
  }
  return out;
}

/** Reçu de la transaction capturée d'un index relu : le fichier `recu-<transaction_hash>.json` que l'index désigne (CP-6), ou null s'il manque, est illisible ou porte un autre nom. */
function recuDeIndex(rep, index) {
  const nom = index.files?.receipts?.[index.transaction_index]?.name;
  if (nom !== `recu-${index.transaction_hash}.json`) return null;
  try {
    const v = JSON.parse(fs.readFileSync(path.join(rep, nom), "utf8"));
    return v && typeof v === "object" && v.result && typeof v.result === "object" && Array.isArray(v.result.logs) ? v.result : null;
  } catch {
    return null;
  }
}

/**
 * CP-2 à CP-6 d'un index relu, contre le jeu du manifeste qui couvre sa
 * hauteur (EX-8.4, EX-9.11) : rend la première vérification en échec
 * ({ check, code, detail }) ou null ; une exception de la vérification est un
 * échec CP-2 (CT-4 §9.4).
 */
function echecIndexRelu(m, rep, x) {
  const lireFichier = (nom) => {
    if (typeof nom !== "string" || path.basename(nom) !== nom) return null;
    const f = path.join(rep, nom);
    return fs.existsSync(f) ? fs.readFileSync(f) : null;
  };
  const jeu = C.jeuPourHauteur(m, x.index.block_number);
  if (!jeu) return { check: "CP-4", code: "capture_incomplete", detail: `aucun jeu pour la hauteur ${x.index.block_number}` };
  try {
    const v = C.verifierCapture({ index: x.index, lireFichier, validators: { validators: jeu.validators }, bft_chain_id: m.bft_chain_id, schemas: schemas() });
    return v.checks.find((r) => r.status !== "reussi") ?? null;
  } catch (err) {
    return { check: "CP-2", code: "capture_incomplete", detail: `vérification impossible : ${String(err?.message ?? err).slice(0, 300)}` };
  }
}

async function cmdExporter(ctx) {
  const o = ctx.options;
  const instance = chargerInstance(o);
  const m = instance.manifeste;
  const rep = path.resolve(exigerOption(o, "captures"));
  const manifeste = lireJSONFichier(exigerOption(o, "manifeste"));
  const d = o.dossier ? lireDossier(o.dossier) : null;
  const sortieRep = path.resolve(exigerOption(o, "sortie"));
  if (fs.existsSync(sortieRep) && fs.readdirSync(sortieRep).length) throw new Arret("usage", null, `${sortieRep} n'est pas vide`);
  let cles;
  if (o.cles) cles = lireJSONFichier(o.cles).keys.map((k) => ({ key_id: k.key_id, public_key: k.public_key }));
  else if (d) cles = d.recorders.map((r) => ({ key_id: r.key_id, public_key: r.public_key }));
  else throw new Arret("usage", null, "--cles ou --dossier est obligatoire (clés qui signent dans le dossier, EX-9.8)");
  const periodHash = hachageManifeste(manifeste);
  const empreinte = C.empreinteAncre({ org_id: manifeste.org_id, journal_id: manifeste.journal_id, period_hash: periodHash }).fingerprint;
  const tous = lireIndexCaptures(rep, ctx);
  const c = adressesContrats(m);
  const avecJournal = (role, pred) =>
    tous.filter(({ index }) => {
      if (index.role !== role) return false;
      const recu = recuDeIndex(rep, index);
      return recu !== null && pred(recu.logs[index.log_index]);
    });
  const cloture = avecJournal("cloture", (j) => j && j.address.toLowerCase() === c.period_registry && j.topics[2]?.toLowerCase() === periodHash);
  const ancre = avecJournal("ancre", (j) => j && j.address.toLowerCase() === c.attestation_registry && j.topics[1]?.toLowerCase() === empreinte);
  if (cloture.length !== 1) throw new Arret("capture_incomplete", "CP-5", `${cloture.length} capture(s) de la clôture de ${periodHash} au lieu d'une`);
  if (ancre.length !== 1) throw new Arret("capture_incomplete", "CP-5", `${ancre.length} capture(s) de l'ancre de ${empreinte} au lieu d'une`);
  const emetteur = "0x" + recuDeIndex(rep, ancre[0].index).logs[ancre[0].index.log_index].topics[2].slice(26).toLowerCase();
  const inscriptions = tous
    .filter(({ index }) => index.role === "inscription")
    .map(({ nom, index }) => {
      const j = recuDeIndex(rep, index)?.logs?.[index.log_index];
      if (!j || !Array.isArray(j.topics) || j.topics.length < 3 || typeof j.data !== "string") return null;
      return { nom, index, org: String(j.topics[1]).toLowerCase(), chainKey: "0x" + String(j.topics[2]).slice(26).toLowerCase(), ed: "0x" + j.data.slice(2, 66).toLowerCase() };
    })
    .filter((x) => x && x.org === manifeste.org_id && x.index.contract === c.recorder_registry);
  const cleManifeste = cles.find((k) => k.key_id === manifeste.recorder_key_id);
  const retenues = [];
  if (cleManifeste) {
    const i = inscriptions.filter((x) => x.ed === cleManifeste.public_key && x.chainKey === emetteur).sort((a, b) => b.index.block_number - a.index.block_number)[0];
    if (i) retenues.push(i);
  }
  for (const k of cles) {
    if (k === cleManifeste) continue;
    const i = inscriptions.filter((x) => x.ed === k.public_key).sort((a, b) => b.index.block_number - a.index.block_number)[0];
    if (i && !retenues.includes(i)) retenues.push(i);
  }
  if (retenues.length > 8) throw new Arret("capture_incomplete", null, `${retenues.length} inscriptions : au plus 8 (CT-6 EX-13.9)`);
  const choisies = [cloture[0], ancre[0], ...retenues];
  const lireFichier = (n) => (typeof n === "string" && path.basename(n) === n && fs.existsSync(path.join(rep, n)) ? fs.readFileSync(path.join(rep, n)) : null);
  for (const x of choisies) {
    const e = echecIndexRelu(m, rep, x);
    if (e) throw new Arret("capture_incomplete", e.check, `${x.nom} : ${e.detail} (EX-9.11)`);
  }
  const dates = [...new Set(choisies.map((x) => x.index.captured_at.slice(0, 10)))].sort();
  const noeuds = [...new Set(choisies.map((x) => x.index.node.validator_id ?? x.index.node.rpc))];
  const parties = C.exporterParties({ captures: choisies.map((x) => ({ index: x.index, lireFichier })), jeux: m.validator_sets, source: `instance ${m.bft_chain_id}, validateur ${noeuds.join(", ")}, captures du ${dates.join(", ")} (CT-4 §9.6)` });
  const fichiers = { "registre.json": [parties.registre, "https://noortrace.example/schemas/v0/registre.schema.json", ""], "certificat-commit.json": [parties.certificat_commit, "https://noortrace.example/schemas/v0/registre.schema.json", "#/$defs/certificat_commit"], "validateurs.json": [parties.validateurs, "https://noortrace.example/schemas/v0/validateurs.schema.json", ""] };
  for (const [nom, [v, id, frag]] of Object.entries(fichiers)) {
    const e = conforme(v, id, frag);
    if (e.length) throw new Arret("capture_incomplete", null, `${nom} non conforme : ${e[0].chemin} : ${e[0].message}`);
  }
  fs.mkdirSync(sortieRep, { recursive: true });
  for (const [nom, [v]] of Object.entries(fichiers)) ecrireSynchronise(path.join(sortieRep, nom), texteJSON(v));
  return { result: "reussi", outputs: { entries: parties.registre.entries.map((x) => ({ role: x.role, block_number: Number(BigInt(x.block.number)) })), certificates: parties.certificat_commit.certificates.map((x) => Number(BigInt(x.height))), files: Object.keys(fichiers).map((n) => path.join(sortieRep, n)) } };
}

// --- verifier ---------------------------------------------------------------

async function cmdVerifier(ctx) {
  const o = ctx.options;
  const instance = chargerInstance(o);
  const m = instance.manifeste;
  const rep = path.resolve(exigerOption(o, "parties"));
  const manifeste = lireJSONFichier(exigerOption(o, "manifeste"));
  const d = o.dossier ? lireDossier(o.dossier) : null;
  const partie = (nom) => (fs.existsSync(path.join(rep, nom)) ? { present: true, octets: fs.readFileSync(path.join(rep, nom)) } : { present: false, raison: "absent du répertoire" });
  const parties = { registre: partie("registre.json"), certificat_commit: partie("certificat-commit.json"), validateurs: partie("validateurs.json") };
  let ancres;
  let source;
  if (o.ancres) {
    ancres = lireJSONFichier(o.ancres);
    const e = conforme(ancres, "https://noortrace.example/schemas/v0/ancres-confiance.schema.json");
    if (e.length) throw new Arret("entree_illisible", null, `fichier d'ancres non conforme : ${e[0].chemin} : ${e[0].message}`);
    source = "fichier_ancres";
  } else {
    const registry = C.ancreRegistreDuManifeste(m, instance.defaut ? "valeurs du réseau de développement (EX-7.2), publication de l'exploitant : ce n'est pas une ancre indépendante (CT-6 §12.5)" : null);
    ancres = { registry, recorders: d ? d.recorders.map((r) => ({ org_id: d.organisation.org_id, journal_id: r.journal_id, key_id: r.key_id, public_key: r.public_key, chain_key: r.chain_key, source: "dossier d'inscription (CT-4 §7.10)" })) : [] };
    source = "publication_exploitant";
  }
  const cles = o.cles ? lireJSONFichier(o.cles).keys.map((k) => ({ key_id: k.key_id, public_key: k.public_key })) : d ? d.recorders.map((r) => ({ key_id: r.key_id, public_key: r.public_key })) : null;
  const r = verifierControle8({ parties, manifeste, periodHash: hachageManifeste(manifeste), cles, ancres, schemas: schemas() });
  const verifications = r.verifications.map((v) => ({ id: v.id, status: v.status, reason: v.reason, detail: v.detail }));
  const out = { anchor_source: source, status: r.statut, summary: r.resume, verifications, n4: r.n4 ? { status: r.n4.status, detail: r.n4.detail } : null, warnings: r.avertissements, statement: r.enonce };
  if (r.statut !== "reussi") return { result: "echoue", outputs: out };
  return { result: "reussi", outputs: out };
}

// --- publier-jeu ------------------------------------------------------------

async function cmdPublierJeu(ctx) {
  const o = ctx.options;
  const fVal = exigerOption(o, "validateurs");
  const val = lireJSONFichier(fVal);
  const depuis = Number(o.depuis ?? 1);
  if (!Number.isSafeInteger(depuis) || depuis < 1) throw new Arret("usage", null, "--depuis : hauteur ≥ 1 (la hauteur 0 est la genèse, jamais décidée)");
  const sortieF = path.resolve(exigerOption(o, "sortie"));
  if (fs.existsSync(sortieF)) throw new Arret("usage", null, `${sortieF} existe déjà`);
  let hachage;
  const validators = Array.isArray(val?.validators) ? val.validators : null;
  if (!validators || validators.length < 4) throw new Arret("entree_illisible", null, "validators.json : au moins quatre validateurs (RG-18, EX-4.11)");
  try {
    hachage = chargerJeuValidateurs({ validators }).hachage;
  } catch (err) {
    throw new Arret("entree_illisible", null, `jeu inexploitable (RG-18) : ${err.message}`);
  }
  const source = `${String(exigerOption(o, "source"))} ; hachage ${hachage}`.slice(0, 512);
  const doc = { version: 0, sets: [{ from_height: depuis, to_height: null, validators: validators.map((v) => ({ id: v.id, pubKeyHex: v.pubKeyHex, ...(v.pqPubKeyHex ? { pqPubKeyHex: v.pqPubKeyHex } : {}) })), source }] };
  const e = conforme(doc, "https://noortrace.example/schemas/v0/validateurs.schema.json");
  if (e.length) throw new Arret("entree_illisible", null, `validateurs-v0 : ${e[0].chemin} : ${e[0].message}`);
  ecrireSynchronise(sortieF, texteJSON(doc));
  return { result: "reussi", outputs: { validator_set_hash: hachage, validators: validators.length, from_height: depuis, file: sortieF } };
}

// --- paquet-client (7.13) ---------------------------------------------------

const ID_SCHEMA_PAQUET = "https://noortrace.example/schemas/v0/paquet-client.schema.json";
const ID_SCHEMA_POLITIQUE = "https://noortrace.example/schemas/v0/politique-approbation.schema.json";
const MANIFESTE_PAQUET = "paquet-client.json";
/** Fichiers à nom fixe du paquet, dans l'ordre d'EX-7.19, et leur rôle ; les fichiers de captures/ suivent. */
const FICHIERS_FIXES = [
  ["inscription-client.json", "dossier"],
  ["instance-registre.json", "manifeste_instance"],
  ["jeu-approbateurs.json", "jeu_approbateurs"],
  ["gabarit-service-approbation.json", "gabarit_service"],
];
/** Rôle de l'index de capture de chaque étape à transaction du dossier (7.1, 9.4). */
const ROLE_CAPTURE_ETAPE = { jeu_approbateurs: "jeu_approbateurs", assignation: "assignation", approvisionnement: "approvisionnement", inscription: "inscription", premiere_ancre: "ancre", premiere_cloture: "cloture" };
/** Forme de chaque rôle de document (table d'EX-7.18) : schéma et fragment. */
const FORME_DU_ROLE = {
  dossier: [C.ID_SCHEMA_INSCRIPTION, ""],
  manifeste_instance: [C.ID_SCHEMA_INSTANCE, ""],
  jeu_approbateurs: [ID_SCHEMA_POLITIQUE, "#/$defs/jeu_approbateurs"],
  gabarit_service: [ID_SCHEMA_PAQUET, "#/$defs/gabarit_service"],
  capture_index: [C.ID_SCHEMA_OPERATIONS, ""],
};

const nomPaquet = (slug) => `paquet-client-${slug}`;
/** Écriture des trois documents que le paquet crée (EX-7.18) : JSON.stringify(objet, null, 2) suivi d'un saut de ligne. */
const ecritureEX718 = (v) => JSON.stringify(v, null, 2) + "\n";
const resumeErreurs = (e) => e.slice(0, 3).map((x) => `${x.chemin} : ${x.message}`).join(" ; ");

/** Ordre d'EX-7.19 : les quatre noms fixes dans leur ordre, puis captures/ dans l'ordre croissant des octets du chemin. */
function ordrePaquet(chemins) {
  const rang = (p) => {
    const i = FICHIERS_FIXES.findIndex(([n]) => n === p);
    return i === -1 ? FICHIERS_FIXES.length : i;
  };
  return [...chemins].sort((a, b) => rang(a) - rang(b) || Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));
}

/** Ce qui manque à un dossier pour être fini (7.10, EX-7.18), ou null. */
function inachevementDossier(d) {
  if (!d.steps.length) return "aucune étape";
  const e = d.steps.find((s) => s.state !== "capturee" && s.state !== "faite");
  if (e) return `étape ${e.step} (${e.subject}) à l'état ${e.state}`;
  const c = d.steps.find((s) => s.state === "capturee" && s.capture === null);
  if (c) return `étape ${c.step} (${c.subject}) capturee sans index de capture`;
  if (!d.result) return "result nul";
  return null;
}

/** Lit un fichier sans suivre de lien symbolique ; refuse ce qui n'est pas un fichier ordinaire. */
function lireSansLien(f) {
  const fd = fs.openSync(f, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error("pas un fichier ordinaire");
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Inventaire du répertoire d'un paquet, sans suivre aucun lien : chemins
 * relatifs (séparateur « / ») des fichiers ordinaires, et chaque entrée qui
 * n'en est pas un (lien symbolique, répertoire autre que captures/, fichier
 * spécial).
 */
function inventairePaquet(rep) {
  const fichiers = [];
  const anomalies = [];
  const parcourir = (relatif) => {
    for (const nom of fs.readdirSync(path.join(rep, relatif)).sort()) {
      const r = relatif ? `${relatif}/${nom}` : nom;
      const st = fs.lstatSync(path.join(rep, r));
      if (st.isSymbolicLink()) anomalies.push({ chemin: r, message: `${r} est un lien symbolique` });
      else if (st.isDirectory()) {
        if (r === "captures") parcourir(r);
        else anomalies.push({ chemin: r, message: `${r} est un répertoire hors de captures/` });
      } else if (st.isFile()) fichiers.push(r);
      else anomalies.push({ chemin: r, message: `${r} n'est pas un fichier ordinaire` });
    }
  };
  parcourir("");
  return { fichiers, anomalies };
}

/** Refus du paquet à un point d'EX-7.22 (le paquet est refusé, rien n'est affirmé de son contenu). */
function refusPaquet(point, code, message, fichier = null) {
  return new Arret(code, null, `EX-7.22, point ${point} : ${message}`, { result: "refuse", outputs: { requirement: "EX-7.22", point, file: fichier } });
}

/** Réponse JSON-RPC complète, telle que CP-6 l'écrit : objet jsonrpc 2.0, id, result objet. */
function estReponseBrute(octets) {
  try {
    const v = JSON.parse(octets.toString("utf8"));
    return v !== null && typeof v === "object" && !Array.isArray(v) && v.jsonrpc === "2.0" && "id" in v && v.result !== null && typeof v.result === "object";
  } catch {
    return false;
  }
}

/**
 * Contrôle du paquet à la réception (EX-7.22), points 1 à 6 dans cet ordre ;
 * le premier écart est un refus du paquet. Rend le manifeste, le dossier, le
 * manifeste d'instance (ou null), les octets du manifeste et le nombre de
 * fichiers listés.
 */
function controlerPaquet(rep) {
  // 1. paquet-client.json est conforme à son schéma.
  const stm = fs.lstatSync(path.join(rep, MANIFESTE_PAQUET), { throwIfNoEntry: false });
  if (!stm || !stm.isFile()) throw refusPaquet(1, "paquet_manifeste", `${MANIFESTE_PAQUET} absent ou n'est pas un fichier ordinaire`, MANIFESTE_PAQUET);
  let octetsManifeste;
  let m;
  try {
    octetsManifeste = lireSansLien(path.join(rep, MANIFESTE_PAQUET));
    m = JSON.parse(octetsManifeste.toString("utf8"));
  } catch (err) {
    throw refusPaquet(1, "paquet_manifeste", `${MANIFESTE_PAQUET} illisible (${err.message})`, MANIFESTE_PAQUET);
  }
  const e1 = conforme(m, ID_SCHEMA_PAQUET);
  if (e1.length) throw refusPaquet(1, "paquet_manifeste", `${MANIFESTE_PAQUET} non conforme à paquet-client-v0 : ${resumeErreurs(e1)}`, MANIFESTE_PAQUET);

  // 2. Chaque fichier du répertoire figure une fois dans files ; chaque entrée désigne un fichier ordinaire de même SHA-256 et de même longueur ; ordre d'EX-7.19.
  const { fichiers, anomalies } = inventairePaquet(rep);
  if (anomalies.length) throw refusPaquet(2, "paquet_fichiers", anomalies[0].message, anomalies[0].chemin);
  const listes = m.files.map((f) => f.path);
  const doublon = listes.find((p, i) => listes.indexOf(p) !== i);
  if (doublon) throw refusPaquet(2, "paquet_fichiers", `${doublon} figure plus d'une fois dans files`, doublon);
  const presents = new Set(fichiers.filter((r) => r !== MANIFESTE_PAQUET));
  for (const r of presents) if (!listes.includes(r)) throw refusPaquet(2, "paquet_fichiers", `${r} est dans le répertoire et pas dans files (fichier en plus)`, r);
  for (const p of listes) if (!presents.has(p)) throw refusPaquet(2, "paquet_fichiers", `${p} est dans files et pas dans le répertoire (fichier en moins)`, p);
  for (const role of ["dossier", "jeu_approbateurs", "gabarit_service"]) if (!m.files.some((f) => f.role === role)) throw refusPaquet(2, "paquet_fichiers", `files ne compte pas le fichier de rôle ${role}`, null);
  const ordre = ordrePaquet(listes);
  const ecart = ordre.findIndex((p, i) => p !== listes[i]);
  if (ecart !== -1) throw refusPaquet(2, "paquet_fichiers", `files ne suit pas l'ordre d'EX-7.19 : rang ${ecart}, ${ordre[ecart]} attendu, ${listes[ecart]} trouvé`, listes[ecart]);
  const octets = {};
  for (const f of m.files) {
    let b;
    try {
      b = lireSansLien(path.join(rep, f.path));
    } catch (err) {
      throw refusPaquet(2, "paquet_fichiers", `${f.path} illisible (${err.code ?? err.message})`, f.path);
    }
    if (b.length !== f.length) throw refusPaquet(2, "paquet_fichiers", `${f.path} : ${b.length} octets, ${f.length} dans files`, f.path);
    const h = sha256(b);
    if (h !== f.sha256) throw refusPaquet(2, "paquet_fichiers", `${f.path} : SHA-256 ${h}, ${f.sha256} dans files`, f.path);
    octets[f.path] = b;
  }

  // 3. Chaque fichier est conforme à la forme de son rôle (table d'EX-7.18).
  if (ecritureEX718(m) !== octetsManifeste.toString("utf8")) throw refusPaquet(3, "paquet_forme", `${MANIFESTE_PAQUET} n'est pas écrit par JSON.stringify(objet, null, 2) suivi d'un saut de ligne (EX-7.18)`, MANIFESTE_PAQUET);
  const docs = {};
  for (const f of m.files) {
    if (!FORME_DU_ROLE[f.role]) {
      if (!estReponseBrute(octets[f.path])) throw refusPaquet(3, "paquet_forme", `${f.path} n'est pas une réponse JSON-RPC complète (jsonrpc 2.0, id, result), comme CP-6 l'écrit`, f.path);
      continue;
    }
    let v;
    try {
      v = JSON.parse(octets[f.path].toString("utf8"));
    } catch (err) {
      throw refusPaquet(3, "paquet_forme", `${f.path} : JSON illisible (${err.message})`, f.path);
    }
    const [id, fragment] = FORME_DU_ROLE[f.role];
    const e = conforme(v, id, fragment);
    if (e.length) throw refusPaquet(3, "paquet_forme", `${f.path} non conforme à la forme du rôle ${f.role} : ${resumeErreurs(e)}`, f.path);
    if ((f.role === "jeu_approbateurs" || f.role === "gabarit_service") && ecritureEX718(v) !== octets[f.path].toString("utf8")) throw refusPaquet(3, "paquet_forme", `${f.path} n'est pas écrit par JSON.stringify(objet, null, 2) suivi d'un saut de ligne (EX-7.18)`, f.path);
    if (f.role === "dossier") {
      const r = inachevementDossier(v);
      if (r) throw refusPaquet(3, "paquet_forme", `${f.path} n'est pas un dossier fini (${r}) : chaque étape capturee ou faite et result rempli (EX-7.18, 7.10)`, f.path);
    }
    if (f.role === "manifeste_instance") {
      // contains n'est pas dans le sous-ensemble de validerSchema : les quatre contrats en service se vérifient ici (RG-16).
      for (const nom of ["AttestationRegistry", "CuratorSetRegistry", "PeriodRegistry", "RecorderRegistry"]) if (!C.contratEnService(v, nom)) throw refusPaquet(3, "paquet_forme", `${f.path} : aucun ${nom} en service (RG-16)`, f.path);
    }
    docs[f.path] = v;
  }
  const d = docs["inscription-client.json"];

  // 4. Organisation et instance.
  if (m.org !== d.organisation.slug) throw refusPaquet(4, "paquet_organisation", `org ${m.org} n'est pas le slug du dossier (${d.organisation.slug})`, MANIFESTE_PAQUET);
  const orgId = C.keccakTexte(m.org);
  if (m.org_id !== orgId) throw refusPaquet(4, "paquet_organisation", `org_id ${m.org_id} différent de keccak256(UTF-8(org)) = ${orgId} (RG-1)`, MANIFESTE_PAQUET);
  if (d.organisation.org_id !== m.org_id) throw refusPaquet(4, "paquet_organisation", `org_id ${m.org_id} différent de organisation.org_id du dossier (${d.organisation.org_id})`, MANIFESTE_PAQUET);
  const instance = { evm_chain_id: d.instance.evm_chain_id, bft_chain_id: d.instance.bft_chain_id, manifest_sha256: d.instance.manifest_sha256 };
  if (!egalJSON(m.instance, instance)) throw refusPaquet(4, "paquet_organisation", `instance ${JSON.stringify(m.instance)} différente de celle du dossier ${JSON.stringify(instance)}`, MANIFESTE_PAQUET);
  const fi = m.files.find((f) => f.role === "manifeste_instance") ?? null;
  if (instance.manifest_sha256 === null && fi) throw refusPaquet(4, "paquet_organisation", "instance-registre.json présent alors que manifest_sha256 est nul", fi.path);
  if (instance.manifest_sha256 !== null && !fi) throw refusPaquet(4, "paquet_organisation", `instance-registre.json absent alors que manifest_sha256 vaut ${instance.manifest_sha256}`, null);
  if (fi && fi.sha256 !== instance.manifest_sha256) throw refusPaquet(4, "paquet_organisation", `SHA-256 d'instance-registre.json ${fi.sha256} différent de manifest_sha256 ${instance.manifest_sha256}`, fi.path);
  // EX-7.18 : le répertoire est nommé paquet-client-<slug> (choix le plus strict : vérifié à la réception).
  if (path.basename(rep) !== nomPaquet(m.org)) throw refusPaquet(4, "paquet_organisation", `répertoire ${path.basename(rep)} : ${nomPaquet(m.org)} attendu (EX-7.18)`, null);

  // 5. Jeu d'approbateurs et gabarit.
  if (!egalJSON(docs["jeu-approbateurs.json"], d.result.approver_set)) throw refusPaquet(5, "paquet_jeu", "jeu-approbateurs.json diffère de result.approver_set du dossier", "jeu-approbateurs.json");
  const g = docs["gabarit-service-approbation.json"];
  if (g.org !== m.org || g.org_id !== m.org_id) throw refusPaquet(5, "paquet_jeu", `org et org_id du gabarit (${g.org}, ${g.org_id}) différents de ceux du manifeste (${m.org}, ${m.org_id})`, "gabarit-service-approbation.json");

  // 6. Captures : l'index de chaque étape, chaque fichier qu'il nomme avec son SHA-256 (CP-6), aucun fichier sans index.
  const parChemin = new Map(m.files.map((f) => [f.path, f]));
  const indexNommes = new Set();
  for (const s of d.steps) {
    if (s.capture === null) continue;
    const p = `captures/${s.capture}`;
    if (parChemin.get(p)?.role !== "capture_index") throw refusPaquet(6, "paquet_captures", `l'étape ${s.step} (${s.subject}) nomme l'index ${s.capture}, absent de captures/`, p);
    indexNommes.add(p);
  }
  const nommes = new Set();
  for (const f of m.files.filter((x) => x.role === "capture_index")) {
    // Choix le plus strict : un index qu'aucune étape ne nomme n'appartient pas au paquet (EX-7.18).
    if (!indexNommes.has(f.path)) throw refusPaquet(6, "paquet_captures", `${f.path} : index qu'aucune étape du dossier ne nomme`, f.path);
    const idx = docs[f.path];
    const designes = [["capture_bloc", idx.files.block], ...idx.files.receipts.map((r) => ["capture_recu", r]), ["capture_certificat", idx.files.certificate]];
    for (const [role, { name, sha256: h }] of designes) {
      const p = `captures/${name}`;
      const e = parChemin.get(p);
      if (!e) throw refusPaquet(6, "paquet_captures", `${f.path} nomme ${name}, absent de captures/ (capture incomplète)`, p);
      if (e.role !== role) throw refusPaquet(6, "paquet_captures", `${p} : rôle ${e.role} dans files, ${role} pour l'index ${f.path}`, p);
      if (e.sha256 !== h) throw refusPaquet(6, "paquet_captures", `${p} : SHA-256 ${e.sha256}, ${h} dans l'index ${f.path} (CP-6)`, p);
      nommes.add(p);
    }
  }
  for (const f of m.files) if (f.role.startsWith("capture_") && f.role !== "capture_index" && !nommes.has(f.path)) throw refusPaquet(6, "paquet_captures", `${f.path} n'est nommé par aucun index`, f.path);
  return { manifeste: m, dossier: d, instance: fi ? docs[fi.path] : null, octetsManifeste, fichiers: m.files.length };
}

/** Octets ASCII mis en minuscules (recherche hexadécimale sans tenir compte de la casse). */
function minusculesAscii(b) {
  const c = Buffer.from(b);
  for (let i = 0; i < c.length; i++) if (c[i] >= 0x41 && c[i] <= 0x5a) c[i] += 0x20;
  return c;
}

/**
 * Formes cherchées d'un secret (EX-7.21) : hexadécimal (comparé en
 * minuscules, ce qui couvre les deux casses, avec et sans 0x) ; base64 et
 * base64url (RFC 4648 §4 et §5), avec et sans remplissage.
 */
function formesSecret(octets) {
  const b64 = octets.toString("base64");
  const b64u = octets.toString("base64url");
  const remplir = (s) => s + "=".repeat((4 - (s.length % 4)) % 4);
  const sans = (s) => s.replace(/=+$/, "");
  return { hexa: Buffer.from(octets.toString("hex"), "ascii"), exactes: [...new Set([b64, sans(b64), remplir(b64u), sans(b64u)])].map((s) => Buffer.from(s, "ascii")) };
}

/**
 * Secrets employés pour l'inscription, désignés par leur référence
 * (EX-7.3) : comptes de l'exploitant, clés de chaîne, graines, et le jeton
 * --jeton. Les valeurs ne quittent jamais la mémoire ; seuls le nom de
 * l'option et la référence (jamais la valeur) sont rendus. Un même couple
 * option et référence donné deux fois n'est cherché qu'une fois.
 */
function secretsDesignes(o, instance) {
  const secrets = [];
  for (const option of ["deployeur", "administrateur", "tresorerie", "relayeur", "exploitant"]) {
    if (o[option] === undefined) continue;
    if (option === "exploitant" && !estDeveloppement(instance)) throw new Arret("reseau_non_developpement", null, "--exploitant n'est admis que sur le réseau de développement (EX-7.3)");
    const k = cleSecp(o[option], instance, { nom: `--${option}` });
    secrets.push({ nom: `--${option}`, reference: o[option], octets: Buffer.from(k.privateKey.slice(2), "hex") });
  }
  for (const ref of o["cle-chaine"] ?? []) secrets.push({ nom: "--cle-chaine", reference: ref, octets: Buffer.from(cleSecp(ref, instance, { nom: "--cle-chaine" }).privateKey.slice(2), "hex") });
  for (const ref of o.graine ?? []) secrets.push({ nom: "--graine", reference: ref, octets: Buffer.from(graineBrute(ref, instance).slice(2), "hex") });
  const jeton = jetonDe(o);
  if (jeton) secrets.push({ nom: "--jeton", reference: o.jeton, texte: Buffer.from(jeton, "utf8") });
  const vus = new Set();
  return secrets.filter((x) => {
    const cle = JSON.stringify([x.nom, x.reference]);
    if (vus.has(cle)) return false;
    vus.add(cle);
    return true;
  });
}

/**
 * EX-7.21 : aucun fichier du paquet ne contient, comme texte, la valeur d'un
 * secret désigné. Une valeur trouvée interdit la remise ; le refus nomme le
 * fichier et l'option, jamais la valeur. Rend secrets_checked (EX-7.30 :
 * options de secrets cherchées, noms et nombre) : { count, references },
 * chaque référence { option, reference } triée par option puis par
 * référence (ordre des unités de code), jamais une valeur.
 */
function resumeSecrets(secrets) {
  const references = secrets.map((s) => ({ option: s.nom, reference: s.reference })).sort((a, b) => (a.option < b.option ? -1 : a.option > b.option ? 1 : a.reference < b.reference ? -1 : a.reference > b.reference ? 1 : 0));
  return { count: references.length, references };
}

function chercherSecrets(rep, secrets) {
  if (!secrets.length) return resumeSecrets(secrets);
  const formes = secrets.map((s) => (s.texte ? { nom: s.nom, exactes: [s.texte], hexa: null } : { nom: s.nom, ...formesSecret(s.octets) }));
  for (const r of inventairePaquet(rep).fichiers) {
    const b = lireSansLien(path.join(rep, r));
    const bas = minusculesAscii(b);
    for (const f of formes) {
      if ((f.hexa && bas.includes(f.hexa)) || f.exactes.some((x) => b.includes(x))) {
        throw new Arret("secret_present", null, `EX-7.21 : ${r} contient la valeur du secret désigné par ${f.nom} ; remise interdite`, { result: "refuse", outputs: { requirement: "EX-7.21", point: null, file: r } });
      }
    }
  }
  return resumeSecrets(secrets);
}

/** Fichier de captures/ nommé par un index ou une étape : nom sans chemin, fichier ordinaire. */
function lireCapturePaquet(rep, nom) {
  if (typeof nom !== "string" || nom.includes("/") || nom.includes("\\") || nom === "." || nom === "..") throw new Arret("capture_incomplete", "CP-6", `nom de capture ${JSON.stringify(nom)} hors de la convention de CP-6`);
  const f = path.join(rep, nom);
  const st = fs.lstatSync(f, { throwIfNoEntry: false });
  if (!st) throw new Arret("capture_incomplete", "CP-6", `${nom} absent de ${rep}`);
  if (!st.isFile()) throw new Arret("capture_incomplete", "CP-6", `${nom} n'est pas un fichier ordinaire (lien symbolique ou autre)`);
  try {
    return lireSansLien(f);
  } catch (err) {
    throw new Arret("capture_incomplete", "CP-6", `${nom} illisible (${err.code ?? err.message})`);
  }
}

/**
 * Captures du paquet (EX-7.18) : pour chaque étape dont capture n'est pas
 * nul, l'index qu'elle nomme et chaque fichier qu'il nomme, recopiés octet
 * pour octet. L'index doit être celui de l'étape (rôle, transaction, bloc,
 * instance) et ses fichiers porter les noms et SHA-256 de CP-6. Rend
 * Map(nom → { role, octets }).
 */
function capturesDuPaquet(d, rep) {
  const captures = new Map();
  const ajouter = (nom, role, octets) => {
    const deja = captures.get(nom);
    if (deja && (deja.role !== role || !deja.octets.equals(octets))) throw new Arret("capture_incomplete", "CP-6", `${nom} nommé deux fois sous des rôles ou des contenus différents`);
    captures.set(nom, { role, octets });
  };
  for (const s of d.steps) {
    if (s.capture === null) continue;
    const octIdx = lireCapturePaquet(rep, s.capture);
    let idx;
    try {
      idx = JSON.parse(octIdx.toString("utf8"));
    } catch (err) {
      throw new Arret("capture_incomplete", "CP-6", `${s.capture} : JSON illisible (${err.message})`);
    }
    const e = conforme(idx, C.ID_SCHEMA_OPERATIONS);
    if (e.length) throw new Arret("capture_incomplete", "CP-6", `${s.capture} non conforme à operations-registre-v0 : ${resumeErreurs(e)}`);
    const quoi = `étape ${s.step} (${s.subject})`;
    if (idx.role !== ROLE_CAPTURE_ETAPE[s.step]) throw new Arret("capture_incomplete", "CP-5", `${quoi} : l'index ${s.capture} a le rôle ${idx.role}`);
    if (idx.transaction_hash !== s.transaction_hash || idx.block_number !== s.block_number || idx.block_hash !== s.block_hash) throw new Arret("capture_incomplete", "CP-2", `${quoi} : l'index ${s.capture} porte une autre transaction ou un autre bloc que l'étape`);
    if (idx.evm_chain_id !== d.instance.evm_chain_id || idx.bft_chain_id !== d.instance.bft_chain_id) throw new Arret("capture_incomplete", "CP-1", `${quoi} : l'index ${s.capture} désigne une autre instance que le dossier`);
    if (s.capture !== `capture-${idx.block_number}-${idx.transaction_index}-${idx.role}.json`) throw new Arret("capture_incomplete", "CP-6", `${quoi} : ${s.capture} n'est pas le nom de CP-6 de cet index`);
    const recu = idx.files.receipts[idx.transaction_index];
    if (!recu || recu.name !== `recu-${idx.transaction_hash}.json`) throw new Arret("capture_incomplete", "CP-6", `${s.capture} : le reçu de rang ${idx.transaction_index} n'est pas recu-${idx.transaction_hash}.json`);
    const designes = [
      [idx.files.block, "capture_bloc", (n) => n === `bloc-${idx.block_number}.json`],
      ...idx.files.receipts.map((r) => [r, "capture_recu", (n) => /^recu-0x[0-9a-f]{64}\.json$/.test(n)]),
      [idx.files.certificate, "capture_certificat", (n) => n === `certificat-${idx.block_number}.json`],
    ];
    for (const [{ name, sha256: h }, role, nomAdmis] of designes) {
      if (!nomAdmis(name)) throw new Arret("capture_incomplete", "CP-6", `${s.capture} nomme ${name}, hors de la convention de CP-6`);
      const b = lireCapturePaquet(rep, name);
      if (sha256(b) !== h) throw new Arret("capture_incomplete", "CP-6", `${name} : SHA-256 ${sha256(b)}, ${h} dans l'index ${s.capture}`);
      ajouter(name, role, b);
    }
    ajouter(s.capture, "capture_index", octIdx);
  }
  return captures;
}

/** Instance du paquet pour EX-7.3 : son manifeste d'instance, ou le réseau de développement (EX-7.2). */
function instanceSansManifeste(d) {
  if (d.instance.evm_chain_id !== C.RESEAU_DEVELOPPEMENT.evm_chain_id || d.instance.bft_chain_id !== C.RESEAU_DEVELOPPEMENT.bft_chain_id) {
    throw new Arret("reseau_non_developpement", null, `dossier sans manifeste d'instance (manifest_sha256 nul) sur ${d.instance.bft_chain_id} : seul le réseau de développement 2124 s'en passe (EX-7.2)`);
  }
  return { manifeste: { nature: "developpement", evm_chain_id: d.instance.evm_chain_id }, manifest_sha256: null, defaut: true };
}

/** Version de l'outil de référence, pour source du manifeste (EX-7.19). */
function versionOutil() {
  try {
    return JSON.parse(fs.readFileSync(path.join(RACINE, "package.json"), "utf8")).version ?? "inconnue";
  } catch {
    return "inconnue";
  }
}

/**
 * paquet-client produire : le paquet de 7.13 depuis un dossier fini et ses
 * captures. Écrit dans un répertoire temporaire de --sortie, se contrôle
 * comme le client (EX-7.22), cherche chaque secret désigné (EX-7.21), puis
 * renomme en <sortie>/paquet-client-<slug> ; tout refus laisse --sortie sans
 * paquet.
 */
async function paquetProduire(ctx) {
  const o = ctx.options;
  const fDossier = path.resolve(exigerOption(o, "dossier"));
  const octetsDossier = lireOctets(fDossier);
  let d;
  try {
    d = JSON.parse(octetsDossier.toString("utf8"));
  } catch (err) {
    throw new Arret("entree_illisible", null, `${fDossier} : JSON illisible (${err.message})`);
  }
  const ed = conforme(d, C.ID_SCHEMA_INSCRIPTION);
  if (ed.length) throw new Arret("entree_illisible", null, `dossier non conforme à inscription-client-v0 : ${resumeErreurs(ed)}`);
  const repCaptures = path.resolve(exigerOption(o, "captures"));
  if (!fs.statSync(repCaptures, { throwIfNoEntry: false })?.isDirectory()) throw new Arret("entree_illisible", null, `${repCaptures} : répertoire des captures absent`);
  const parent = path.resolve(exigerOption(o, "sortie"));
  if (o["prepare-par"] === "" || o["prepare-par"] === true) throw new Arret("usage", null, "--prepare-par attend un texte non vide");
  const inacheve = inachevementDossier(d);
  if (inacheve) throw new Arret("dossier_inacheve", null, `dossier non fini (${inacheve}) : le paquet se produit à la fin de l'inscription, chaque étape capturee ou faite et result rempli (EX-7.18, 7.10)`);

  // Instance : le manifeste que nomme le dossier, ou le réseau de développement sans manifeste (EX-7.2).
  let instance;
  let octetsInstance = null;
  if (d.instance.manifest_sha256 === null) {
    if (o.instance !== undefined) throw new Arret("usage", null, "le dossier n'a pas de manifeste d'instance (manifest_sha256 nul, EX-7.2) : --instance ne s'applique pas");
    instance = instanceSansManifeste(d);
  } else {
    if (o.instance === undefined) throw new Arret("usage", null, `--instance est obligatoire : le dossier nomme le manifeste d'instance ${d.instance.manifest_sha256}`);
    instance = chargerInstance(o);
    octetsInstance = lireOctets(o.instance, "instance_illisible");
    const mi = instance.manifeste;
    if (sha256(octetsInstance) !== d.instance.manifest_sha256) throw new Arret("chaine_differente", null, `SHA-256 de --instance ${sha256(octetsInstance)} différent de manifest_sha256 du dossier ${d.instance.manifest_sha256} : ce n'est pas la révision de l'inscription`);
    if (d.instance.evm_chain_id !== mi.evm_chain_id || d.instance.bft_chain_id !== mi.bft_chain_id || d.instance.genesis_sha256 !== mi.genesis.sha256 || !egalJSON(d.instance.contracts, adressesContrats(mi))) {
      throw new Arret("chaine_differente", null, "le dossier désigne une autre instance que --instance (bft_chain_id, evm_chain_id, genesis_sha256 ou contrats, EX-4.1)");
    }
  }
  // OP-4 hors ligne : le dossier remis est cohérent (slug, org_id, journaux, jeu, classes de garde en production).
  await ctx.op("OP-4", async () => {
    const r = C.verifierDossierInscription(d, { schemas: schemas(), nature: instance.manifeste.nature, comptes: (instance.manifeste.accounts ?? []).map((x) => x.address), ...optionsProvision(instance.manifeste) });
    if (r.status !== "reussi") throw new Arret(r.code === "entree_illisible" ? "jeu_invalide" : r.code, "OP-4", r.detail);
  });
  const secrets = secretsDesignes(o, instance);

  // Gabarit (EX-7.20) : console_origin et administrators tels que le client les a donnés, sinon null.
  const gabarit = { version: 0, org: d.organisation.slug, org_id: d.organisation.org_id, console_origin: o["console-origin"] ?? null, administrators: o["administrateur-annuaire"] ?? null };
  const eg = conforme(gabarit, ID_SCHEMA_PAQUET, "#/$defs/gabarit_service");
  if (eg.length) throw new Arret("entree_illisible", null, `gabarit hors de paquet-client-v0#/$defs/gabarit_service : ${resumeErreurs(eg)} ; --console-origin et --administrateur-annuaire se recopient tels que le client les a donnés, sous les formes de configuration-approbation-v0 (EX-7.20)`);

  const captures = capturesDuPaquet(d, repCaptures);
  const contenus = new Map([
    ["inscription-client.json", { role: "dossier", octets: octetsDossier }],
    ...(octetsInstance ? [["instance-registre.json", { role: "manifeste_instance", octets: octetsInstance }]] : []),
    ["jeu-approbateurs.json", { role: "jeu_approbateurs", octets: Buffer.from(ecritureEX718(d.result.approver_set), "utf8") }],
    ["gabarit-service-approbation.json", { role: "gabarit_service", octets: Buffer.from(ecritureEX718(gabarit), "utf8") }],
    ...[...captures].map(([nom, c]) => [`captures/${nom}`, c]),
  ]);
  const files = ordrePaquet([...contenus.keys()]).map((p) => ({ path: p, role: contenus.get(p).role, sha256: sha256(contenus.get(p).octets), length: contenus.get(p).octets.length }));
  const manifeste = {
    version: 0,
    org: d.organisation.slug,
    org_id: d.organisation.org_id,
    instance: { evm_chain_id: d.instance.evm_chain_id, bft_chain_id: d.instance.bft_chain_id, manifest_sha256: d.instance.manifest_sha256 },
    files,
    prepared_by: String(o["prepare-par"] ?? "exploitant (noortrace-registre.mjs paquet-client produire)").slice(0, 256),
    prepared_at: maintenant(),
    source: `scripts/registre/noortrace-registre.mjs paquet-client produire, version ${versionOutil()} (CT-4 §7.13, révision 0.6)`.slice(0, 512),
  };
  const texteManifeste = ecritureEX718(manifeste);

  const nom = nomPaquet(d.organisation.slug);
  const final = path.join(parent, nom);
  if (fs.existsSync(final)) throw new Arret("usage", null, `${final} existe déjà`);
  fs.mkdirSync(parent, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(parent, `.${nom}.`));
  try {
    const rp = path.join(tmp, nom);
    fs.mkdirSync(path.join(rp, "captures"), { recursive: true });
    for (const f of files) ecrireSynchronise(path.join(rp, f.path), contenus.get(f.path).octets);
    ecrireSynchronise(path.join(rp, MANIFESTE_PAQUET), texteManifeste);
    controlerPaquet(rp);
    const n = chercherSecrets(rp, secrets);
    if (fs.existsSync(final)) throw new Arret("usage", null, `${final} existe déjà`);
    fs.renameSync(rp, final);
    ctx.log(`paquet écrit : ${final} (${files.length} fichiers et le manifeste ; ${n} secret(s) cherché(s), aucun trouvé)`);
    return { result: "reussi", outputs: { directory: final, org: manifeste.org, org_id: manifeste.org_id, files: files.length, manifest_sha256: sha256(Buffer.from(texteManifeste, "utf8")), secrets_checked: n } };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/**
 * paquet-client controler : contrôle du client à la réception (EX-7.22,
 * points 1 à 6) ; avec des références de secrets (celles d'EX-7.21), le
 * contrôle du producteur avant la remise suit.
 */
async function paquetControler(ctx) {
  const o = ctx.options;
  const rep = path.resolve(exigerOption(o, "paquet"));
  const st = fs.lstatSync(rep, { throwIfNoEntry: false });
  if (!st) throw new Arret("entree_illisible", null, `${rep} absent`);
  if (!st.isDirectory()) throw new Arret("entree_illisible", null, `${rep} n'est pas un répertoire (un lien symbolique n'est pas suivi)`);
  const r = controlerPaquet(rep);
  const instance = r.instance ? { manifeste: r.instance, manifest_sha256: r.manifeste.instance.manifest_sha256, defaut: false } : instanceSansManifeste(r.dossier);
  const n = chercherSecrets(rep, secretsDesignes(o, instance));
  return { result: "reussi", outputs: { directory: rep, org: r.manifeste.org, org_id: r.manifeste.org_id, files: r.fichiers, manifest_sha256: sha256(r.octetsManifeste), secrets_checked: n } };
}

async function cmdPaquetClient(ctx, positionnels) {
  const [operation, ...reste] = positionnels;
  if (reste.length) throw new Arret("usage", null, `paquet-client : argument en trop ${JSON.stringify(reste[0])}`);
  if (operation === "produire") return paquetProduire(ctx);
  if (operation === "controler") return paquetControler(ctx);
  throw new Arret("usage", null, `paquet-client produire|controler attendu, reçu ${JSON.stringify(operation ?? "")}`);
}

// ---------------------------------------------------------------------------
// Entrée
// ---------------------------------------------------------------------------

const TABLE = {
  etat: cmdEtat,
  "cles-essai": cmdClesEssai,
  "inscrire-client": cmdInscrireClient,
  approvisionner: cmdApprovisionner,
  condense: cmdCondense,
  signer: cmdSigner,
  "inscrire-cle": cmdInscrireCle,
  "revoquer-cle": cmdRevoquerCle,
  "manifeste-essai": cmdManifesteEssai,
  ancrer: cmdAncrer,
  clore: cmdClore,
  "administrer-jeu": cmdAdministrerJeu,
  reassigner: cmdReassigner,
  capturer: cmdCapturer,
  exporter: cmdExporter,
  verifier: cmdVerifier,
  "publier-jeu": cmdPublierJeu,
  "paquet-client": cmdPaquetClient,
};

/**
 * Exécute une commande. `argv` : arguments après le nom du programme ;
 * `flux` : { stdout, stderr } (process par défaut). Rend { code, sortie }.
 */
export async function executer(argv, flux = { stdout: process.stdout, stderr: process.stderr }) {
  const commande = argv[0];
  let ctx = new Contexte(commande ?? "etat", {}, flux);
  let resultat;
  try {
    if (!commande || !TABLE[commande]) throw new Arret("usage", null, `commande inconnue ${JSON.stringify(commande ?? "")} : ${COMMANDES.join(", ")}`);
    const { positionnels, options } = analyserOptions(argv.slice(1), commande === "paquet-client" ? REPETABLES_PAQUET : REPETABLES);
    ctx = new Contexte(commande, options, flux);
    JETON_BEARER = jetonDe(options);
    const r = await TABLE[commande](ctx, positionnels);
    resultat = sortie(commande, r.result, ctx.checks, null, r.outputs);
  } catch (err) {
    if (err instanceof Arret) {
      resultat = sortie(commande, err.result, ctx.checks, { code: err.code, check: err.check ?? null, message: String(err.message || err.code).slice(0, 2048) }, err.outputs ?? {});
    } else {
      flux.stderr.write(`noortrace-registre : erreur interne : ${err?.stack ?? err}\n`);
      resultat = sortie(commande, "inutilisable", ctx.checks, { code: "entree_illisible", check: null, message: `erreur interne : ${String(err?.message ?? err).slice(0, 1900)}` }, {});
    }
  }
  flux.stdout.write(JSON.stringify(resultat, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n");
  return { code: resultat.exit_code, sortie: resultat };
}

/** Chemin réel d'un fichier (liens symboliques résolus), ou null ; la garde de lancement le compare à celui du module. */
function cheminReel(p) {
  try {
    return fs.realpathSync(path.resolve(p));
  } catch {
    return null;
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === cheminReel(process.argv[1])) {
  executer(process.argv.slice(2)).then(({ code }) => {
    process.exitCode = code;
  });
}

export { getAddress };

// Seconde signature des transactions sur une chaîne noorchain 2.1
// (`docs/POST_QUANTUM_2.1.md` de noorchain-core, lot E5 ; `core/pqtx`,
// `core/node/pq_registry.go`).
//
// La chaîne garde l'adresse Ethereum de l'expéditeur et sa signature
// secp256k1 ; elle exige en plus, quand sa politique le demande
// (`noor_pqTxPolicy`, `required`), une signature ML-DSA-65 (FIPS 204) du
// hachage de la transaction, par la clé que le registre natif « NOORPQREG »
// associe à l'adresse :
//
//   enveloppe   0x4E ‖ RLP([transaction signée, signature ML-DSA-65])
//               signature du keccak256 de la transaction signée, sous le
//               contexte FIPS 204 « noor/v1/pqtx » ;
//   liaison     bind(who, pqPub, secpSig, pqSig) au registre, où les deux clés
//               signent keccak256("NOORCHAIN pq bind v1" ‖ chainId sur 8
//               octets ‖ who ‖ keccak256(pqPub)) : secp256k1 sous le préfixe
//               EIP-191, ML-DSA-65 sans contexte.
//
// Le hachage d'une transaction enveloppée est celui de la transaction
// intérieure, et le bloc porte la transaction intérieure : reçus, captures
// (CT-4 §9) et vérificateurs ne voient pas l'enveloppe. Seul l'envoi change.
//
// La clé post-quantique se donne par sa graine de 32 octets (ξ de FIPS 204,
// `ML-DSA.KeyGen_internal`) ; la clé publique fait 1952 octets, une signature
// 3309.

import { keccak256, sha256 } from "@noortrace/noyau";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { concatener, entierVersOctets, estOctets, hexVersOctets, octetsVersHex, rlpListe, rlpOctets, utf8Octets, ErreurRlp, decoderRlp } from "./octets.mjs";
import { hachageSigne } from "./encodage.mjs";
import { recouvrerSignataire } from "./cle-chaine.mjs";
import { TAILLE_CLE_PQ, TAILLE_SIGNATURE_PQ } from "./certificat.mjs";

/** Octet de type de l'enveloppe (« N »). */
export const TYPE_ENVELOPPE_PQ = 0x4e;
/** Contexte FIPS 204 de la signature d'enveloppe. */
export const CONTEXTE_ENVELOPPE_PQ = utf8Octets("noor/v1/pqtx");
/** Domaine du condensé de liaison. */
export const DOMAINE_LIAISON_PQ = "NOORCHAIN pq bind v1";
/** Registre natif adresse → clé ML-DSA-65 (« NOORPQREG »). */
export const REGISTRE_PQ = "0x00000000000000000000004e4f4f525051524547";
export const TAILLE_GRAINE_PQ = 32;

const SELECTEUR_BIND = keccak256(utf8Octets("bind(address,bytes,bytes,bytes)")).subarray(0, 4);

function graineDe(graine) {
  const g = typeof graine === "string" ? hexVersOctets(graine.startsWith("0x") ? graine : `0x${graine}`, TAILLE_GRAINE_PQ) : graine;
  if (!estOctets(g) || g.length !== TAILLE_GRAINE_PQ) throw new TypeError(`graine post-quantique : ${TAILLE_GRAINE_PQ} octets attendus`);
  return g;
}

function octetsDe(v, quoi) {
  const o = typeof v === "string" ? hexVersOctets(v) : v;
  if (!estOctets(o)) throw new TypeError(`${quoi} : octets ou hexadécimal attendus`);
  return o;
}

/** Clé publique ML-DSA-65 (1952 octets) de la graine. */
export function clePubliquePq(graine) {
  return ml_dsa65.keygen(graineDe(graine)).publicKey;
}

/**
 * Représentant µ de 64 octets d'un message (FIPS 204, algorithme 2 et §6.2) :
 * `SHAKE256(tr ‖ 0x00 ‖ |contexte| ‖ contexte ‖ message, 64)`, avec
 * `tr = SHAKE256(clé publique, 64)`. Un service de garde qui signe « µ
 * externe » (AWS KMS, `MessageType: EXTERNAL_MU`) reçoit ce représentant : la
 * signature rendue est celle de ML-DSA.Sign(message, contexte).
 */
export function representantMuPq(clePublique, message, contexte = new Uint8Array(0)) {
  const cle = octetsDe(clePublique, "clé publique");
  if (cle.length !== TAILLE_CLE_PQ) throw new TypeError(`clé publique post-quantique : ${TAILLE_CLE_PQ} octets attendus`);
  if (!estOctets(contexte) || contexte.length > 255) throw new TypeError("contexte FIPS 204 : au plus 255 octets");
  const tr = shake256(cle, { dkLen: 64 });
  return shake256(concatener(tr, Uint8Array.of(0, contexte.length), contexte, octetsDe(message, "message")), { dkLen: 64 });
}

/**
 * Détenteur d'une clé ML-DSA-65 : `clePublique()` (1 952 octets) et
 * `signer(message, contexte)` (3 309 octets, FIPS 204), qui peut être
 * asynchrone. La clé privée ne sort pas de l'objet : un coffre la garde
 * (`SignatairePqKms` de l'enregistreur), ou, hors production, une graine en
 * mémoire (`SignatairePqGraine`).
 */
export class SignatairePq {
  clePublique() {
    throw new Error("SignatairePq.clePublique non mise en œuvre");
  }

  signer(message, contexte) {
    void message;
    void contexte;
    throw new Error("SignatairePq.signer non mise en œuvre");
  }

  effacer() {}
}

/** Clé ML-DSA-65 d'une graine de 32 octets tenue en mémoire : développement, démonstration et essais. */
export class SignatairePqGraine extends SignatairePq {
  #graine;
  #publique;

  constructor(graine) {
    super();
    this.#graine = Uint8Array.from(graineDe(graine));
    this.#publique = ml_dsa65.keygen(this.#graine).publicKey;
  }

  get garde() {
    return "graine";
  }

  clePublique() {
    return this.#publique;
  }

  signer(message, contexte = new Uint8Array(0)) {
    if (this.#graine === null) throw new Error("graine post-quantique effacée");
    return ml_dsa65.sign(octetsDe(message, "message"), ml_dsa65.keygen(this.#graine).secretKey, contexte.length ? { context: contexte } : {});
  }

  effacer() {
    this.#graine?.fill(0);
    this.#graine = null;
  }

  toJSON() {
    return { garde: "graine" };
  }
}

/** Rend un `SignatairePq` : l'objet lui-même, ou celui d'une graine (octets ou hexadécimal). */
export function versSignatairePq(x) {
  return x instanceof SignatairePq ? x : new SignatairePqGraine(x);
}

/** Enveloppe `0x4E` d'une transaction signée, la seconde signature étant demandée au détenteur de la clé. */
export async function envelopperTransactionAvecPq(transactionSignee, pq) {
  const brute = octetsDe(transactionSignee, "transaction signée");
  if (brute.length < 2) throw new TypeError("transaction signée vide");
  if (brute[0] === TYPE_ENVELOPPE_PQ) throw new Error("transaction déjà enveloppée");
  const signature = await versSignatairePq(pq).signer(keccak256(brute), CONTEXTE_ENVELOPPE_PQ);
  if (!estOctets(signature) || signature.length !== TAILLE_SIGNATURE_PQ) throw new Error(`signature post-quantique : ${TAILLE_SIGNATURE_PQ} octets attendus`);
  return concatener(Uint8Array.of(TYPE_ENVELOPPE_PQ), rlpListe([rlpOctets(brute), rlpOctets(signature)]));
}

/** Signature d'enveloppe : ML-DSA-65 du keccak256 de la transaction signée, contexte « noor/v1/pqtx ». */
export function signerEnveloppePq(graine, transactionSignee) {
  const brute = octetsDe(transactionSignee, "transaction signée");
  if (brute.length < 2) throw new TypeError("transaction signée vide");
  return ml_dsa65.sign(keccak256(brute), ml_dsa65.keygen(graineDe(graine)).secretKey, { context: CONTEXTE_ENVELOPPE_PQ });
}

/** `0x4E ‖ RLP([transaction signée, signature])` ; refuse une transaction déjà enveloppée. */
export function envelopperTransactionPq(transactionSignee, graine) {
  const brute = octetsDe(transactionSignee, "transaction signée");
  if (brute[0] === TYPE_ENVELOPPE_PQ) throw new Error("transaction déjà enveloppée");
  return concatener(Uint8Array.of(TYPE_ENVELOPPE_PQ), rlpListe([rlpOctets(brute), rlpOctets(signerEnveloppePq(graine, brute))]));
}

/**
 * Relit des octets à soumettre : `{ enveloppee, interieure, signature }`. Une
 * transaction nue est rendue telle quelle ; une enveloppe illisible rend null.
 */
export function lireEnveloppePq(octets) {
  const o = octetsDe(octets, "transaction");
  if (o.length === 0) return null;
  if (o[0] !== TYPE_ENVELOPPE_PQ) return { enveloppee: false, interieure: o, signature: null };
  let champs;
  try {
    champs = decoderRlp(o.subarray(1));
  } catch (e) {
    if (e instanceof ErreurRlp) return null;
    throw e;
  }
  if (!Array.isArray(champs) || champs.length !== 2 || !estOctets(champs[0]) || !estOctets(champs[1])) return null;
  if (champs[0].length < 2 || champs[0][0] === TYPE_ENVELOPPE_PQ || champs[1].length !== TAILLE_SIGNATURE_PQ) return null;
  return { enveloppee: true, interieure: champs[0], signature: champs[1] };
}

/**
 * Transactions d'un bloc telles que l'en-tête les compte. La proposition du
 * consensus de noorchain 2.1 porte chaque transaction comme elle a été
 * soumise, donc sous son enveloppe quand elle en a une, alors que
 * `transactionsRoot` et le hachage d'une transaction portent sur la
 * transaction intérieure (constaté sur une chaîne réelle le 28 décembre 2026).
 * Rend `{ interieures, signatures }` (`signatures[k]` null pour une
 * transaction nue), ou null si une enveloppe est illisible.
 */
export function transactionsInterieuresPq(txsRaw) {
  const interieures = [];
  const signatures = [];
  for (const t of txsRaw) {
    const lue = estOctets(t) ? lireEnveloppePq(t) : null;
    if (lue === null) return null;
    interieures.push(lue.interieure);
    signatures.push(lue.signature);
  }
  return { interieures, signatures };
}

/** Vrai quand `signature` est ML-DSA-65 de `message` sous `contexte` par `clePublique` (FIPS 204). Jamais d'exception. */
export function verifierSignaturePq(clePublique, message, signature, contexte = new Uint8Array(0)) {
  try {
    const cle = octetsDe(clePublique, "clé publique");
    const sig = octetsDe(signature, "signature");
    if (cle.length !== TAILLE_CLE_PQ || sig.length !== TAILLE_SIGNATURE_PQ) return false;
    return ml_dsa65.verify(sig, octetsDe(message, "message"), cle, contexte.length ? { context: contexte } : {}) === true;
  } catch {
    return false;
  }
}

/** Vrai quand `signature` est celle de la transaction intérieure par `clePublique`. Jamais d'exception. */
export function verifierEnveloppePq(clePublique, transactionSignee, signature) {
  try {
    const cle = octetsDe(clePublique, "clé publique");
    const sig = octetsDe(signature, "signature");
    if (cle.length !== TAILLE_CLE_PQ || sig.length !== TAILLE_SIGNATURE_PQ) return false;
    return ml_dsa65.verify(sig, keccak256(octetsDe(transactionSignee, "transaction signée")), cle, { context: CONTEXTE_ENVELOPPE_PQ }) === true;
  } catch {
    return false;
  }
}

/** Condensé de liaison : keccak256(domaine ‖ chainId sur 8 octets ‖ adresse ‖ keccak256(clé publique)). */
export function condenseLiaisonPq(evmChainId, adresse, clePublique) {
  const cle = octetsDe(clePublique, "clé publique");
  if (cle.length !== TAILLE_CLE_PQ) throw new TypeError(`clé publique post-quantique : ${TAILLE_CLE_PQ} octets attendus`);
  return keccak256(concatener(utf8Octets(DOMAINE_LIAISON_PQ), entierVersOctets(BigInt(evmChainId), 8), hexVersOctets(adresse, 20), keccak256(cle)));
}

const mot = (n) => entierVersOctets(BigInt(n), 32);
const queue = (b) => concatener(mot(b.length), b, new Uint8Array((32 - (b.length % 32)) % 32));

/**
 * Données d'appel de `bind(who, pqPub, secpSig, pqSig)` : le signataire de la
 * clé de chaîne (`adresse()`, `signerCondense(hash32)`) et la graine signent
 * le condensé de liaison. Rend `{ to, data, condense, cle_publique }`.
 */
export async function appelLiaisonPq({ evmChainId, signataire, graine = null, pq = null }) {
  const detenteur = versSignatairePq(pq ?? graine);
  const adresse = signataire.adresse();
  const cle = detenteur.clePublique();
  const condense = condenseLiaisonPq(evmChainId, adresse, cle);
  const s = await signataire.signerCondense(hachageSigne(condense));
  const secp = concatener(hexVersOctets(s.r, 32), hexVersOctets(s.s, 32), Uint8Array.of(Number(s.v)));
  const sigPq = await detenteur.signer(condense, new Uint8Array(0));
  if (!estOctets(sigPq) || sigPq.length !== TAILLE_SIGNATURE_PQ) throw new Error(`signature post-quantique : ${TAILLE_SIGNATURE_PQ} octets attendus`);
  const q = [queue(cle), queue(secp), queue(sigPq)];
  const tete = 4 * 32;
  const data = concatener(
    SELECTEUR_BIND, concatener(new Uint8Array(12), hexVersOctets(adresse, 20)),
    mot(tete), mot(tete + q[0].length), mot(tete + q[0].length + q[1].length), ...q,
  );
  return { to: REGISTRE_PQ, data, condense: octetsVersHex(condense), cle_publique: octetsVersHex(cle) };
}

/** Longueur des données d'appel de `bind` : sélecteur, quatre mots de tête, puis les trois champs d'octets avec leur longueur. */
export const TAILLE_APPEL_LIAISON_PQ = 4 + 4 * 32 + (32 + TAILLE_CLE_PQ) + (32 + 96) + (32 + 3328);

/**
 * Lit et vérifie les données d'appel d'une liaison `bind(who, pqPub,
 * secpSig, pqSig)` qu'un relais porte pour un compte sans solde (complément
 * du 2026-12-29 : sur une chaîne qui exige l'enveloppe, le nœud refuse un
 * versement vers un compte sans clé inscrite). Contrôles, hors ligne : forme
 * exacte de l'encodage (celle d'`appelLiaisonPq`, aucun octet de trop), `who`
 * égal à `adresse`, signature secp256k1 du condensé de liaison sous EIP-191
 * recouvrant `who`, signature ML-DSA-65 du même condensé par `pqPub`. Rend
 * `{ ok: true, to, data, cle_publique, condense_cle }` (`condense_cle` : ce
 * que `keyHashOf` rendra) ou `{ ok: false, detail }`. Jamais d'exception.
 */
export function verifierAppelLiaisonPq({ evmChainId, adresse, data }) {
  const refus = (detail) => ({ ok: false, detail });
  let o;
  try {
    o = typeof data === "string" ? hexVersOctets(data) : data;
  } catch {
    return refus("données d'appel illisibles");
  }
  if (!estOctets(o) || o.length !== TAILLE_APPEL_LIAISON_PQ) return refus(`données d'appel : ${TAILLE_APPEL_LIAISON_PQ} octets attendus`);
  const egal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  if (!egal(o.subarray(0, 4), SELECTEUR_BIND)) return refus("sélecteur différent de bind(address,bytes,bytes,bytes)");
  const corps = o.subarray(4);
  if (!corps.subarray(0, 12).every((x) => x === 0)) return refus("adresse mal encodée");
  let who;
  try {
    who = hexVersOctets(adresse, 20);
  } catch {
    return refus("adresse attendue illisible");
  }
  if (!egal(corps.subarray(12, 32), who)) return refus("la liaison est celle d'une autre adresse");
  const cle = corps.subarray(160, 160 + TAILLE_CLE_PQ);
  const secp = corps.subarray(160 + TAILLE_CLE_PQ + 32, 160 + TAILLE_CLE_PQ + 32 + 65);
  const debutPq = 160 + TAILLE_CLE_PQ + 32 + 96 + 32;
  const sigPq = corps.subarray(debutPq, debutPq + TAILLE_SIGNATURE_PQ);
  // L'encodage attendu se reconstruit et se compare en entier : décalages, longueurs et bourrage compris.
  const q = [queue(cle), queue(secp), queue(sigPq)];
  const tete = 4 * 32;
  const attendu = concatener(SELECTEUR_BIND, new Uint8Array(12), who, mot(tete), mot(tete + q[0].length), mot(tete + q[0].length + q[1].length), ...q);
  if (!egal(o, attendu)) return refus("encodage différent de celui de bind(who, pqPub, secpSig, pqSig)");
  const condense = condenseLiaisonPq(evmChainId, adresse, cle);
  const signataire = recouvrerSignataire(hachageSigne(condense), { r: secp.subarray(0, 32), s: secp.subarray(32, 64), v: secp[64] });
  if (signataire === null || !egal(hexVersOctets(signataire, 20), who)) return refus("signature secp256k1 du condensé de liaison : elle n'est pas celle de l'adresse");
  if (!verifierSignaturePq(cle, condense, sigPq)) return refus("signature ML-DSA-65 du condensé de liaison invalide");
  return { ok: true, to: REGISTRE_PQ, data: octetsVersHex(o), cle_publique: octetsVersHex(cle), condense_cle: octetsVersHex(keccak256(cle)) };
}

const SELECTEUR_KEY_HASH_OF = keccak256(utf8Octets("keyHashOf(address)")).subarray(0, 4);

/**
 * Appel de lecture `keyHashOf(adresse)` au registre natif : `{ to, data }`
 * pour `eth_call`. Le retour est le keccak256 de la clé liée, ou 32 octets
 * nuls. `noor_pqKeyOf` n'est pas employé : le nœud y répond sans membre
 * `result` pour un compte non lié.
 */
export function appelCleLieePq(adresse) {
  return { to: REGISTRE_PQ, data: octetsVersHex(concatener(SELECTEUR_KEY_HASH_OF, new Uint8Array(12), hexVersOctets(adresse, 20))) };
}

/** Lit le retour de `keyHashOf` : hex32 en minuscules, null sans liaison ; lève si le retour n'a pas 32 octets. */
export function lireCleLieePq(retour) {
  if (typeof retour !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(retour)) throw new TypeError("keyHashOf : 32 octets attendus");
  return /^0x0+$/.test(retour) ? null : retour.toLowerCase();
}

/** Ce que `keyHashOf` rend pour un compte lié à la clé de cette graine. */
export function condenseClePq(graine) {
  return octetsVersHex(keccak256(versSignatairePq(graine).clePublique()));
}

/**
 * État de la liaison d'un compte d'après le retour de `keyHashOf` :
 * `liee` (à la clé de cette graine), `absente`, ou `autre` (une autre clé :
 * seule `rotate`, sous l'ancienne clé, la change).
 */
export function etatLiaisonPq(retour, graine) {
  const lue = lireCleLieePq(retour);
  return lue === null ? "absente" : lue === condenseClePq(graine) ? "liee" : "autre";
}

/**
 * Source de graines lue d'un document `{ "version": 0, "seeds": { "<adresse>":
 * "<64 hexadécimaux>" }, "development_label": "<libellé>" | null }` : rend
 * `(adresse) → Uint8Array(32) | null`. `development_label`, admis seulement
 * quand `developpement` est vrai, donne à toute adresse absente de `seeds` la
 * graine de TEST SHA-256(libellé ‖ adresse en minuscules) : valeur publique,
 * pour la démonstration et les bancs d'essai.
 */
export function sourceGrainesPq(document, { developpement = false } = {}) {
  const d = document;
  if (d === null || typeof d !== "object" || Array.isArray(d) || d.version !== 0) throw new TypeError("graines post-quantiques : document { version: 0, seeds } attendu");
  const inconnus = Object.keys(d).filter((k) => !["version", "seeds", "development_label"].includes(k));
  if (inconnus.length) throw new TypeError(`graines post-quantiques : membre inconnu ${inconnus[0]}`);
  const seeds = d.seeds ?? {};
  if (seeds === null || typeof seeds !== "object" || Array.isArray(seeds)) throw new TypeError("graines post-quantiques : seeds doit être un objet");
  const table = new Map();
  for (const [adresse, graine] of Object.entries(seeds)) {
    if (!/^0x[0-9a-f]{40}$/.test(adresse)) throw new TypeError("graines post-quantiques : adresse de 20 octets en hexadécimal minuscule attendue");
    if (typeof graine !== "string" || !/^[0-9a-f]{64}$/.test(graine)) throw new TypeError(`graines post-quantiques : graine de ${adresse} : 64 hexadécimaux minuscules attendus`);
    table.set(adresse, hexVersOctets(`0x${graine}`, TAILLE_GRAINE_PQ));
  }
  const libelle = d.development_label ?? null;
  if (libelle !== null && (typeof libelle !== "string" || libelle.length === 0)) throw new TypeError("graines post-quantiques : development_label doit être une chaîne non vide ou null");
  if (libelle !== null && !developpement) throw new TypeError("graines post-quantiques : development_label n'est admis que sur une instance de développement");
  return (adresse) => {
    const a = String(adresse).toLowerCase();
    return table.get(a) ?? (libelle !== null && /^0x[0-9a-f]{40}$/.test(a) ? sha256(utf8Octets(`${libelle}${a}`)) : null);
  };
}

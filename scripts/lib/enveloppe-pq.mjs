// Seconde signature des transactions d'une chaîne noorchain 2.1 (CT-4
// EX-8.15, complément du 2026-12-28) : écriture de référence, indépendante de
// celle du composant d'ancrage (paquets/ancrage/src/registre/enveloppe-pq.mjs)
// et de celle de l'agent d'inscription. Bibliothèques : ethers (keccak256,
// RLP, ABI, secp256k1) et @noble/post-quantum (ML-DSA-65, FIPS 204).
//
// - Enveloppe : `0x4E ‖ RLP([transaction signée, signature])`, la signature
//   ML-DSA-65 (3 309 octets) portant sur keccak256(transaction signée) sous
//   le contexte « noor/v1/pqtx ». Le hachage de la transaction reste celui de
//   la transaction intérieure.
// - Liaison : `bind(who, pqPub, secpSig, pqSig)` au registre natif NOORPQREG ;
//   les deux clés signent keccak256(« NOORCHAIN pq bind v1 » ‖ identifiant de
//   chaîne sur 8 octets ‖ adresse ‖ keccak256(clé publique)), secp256k1 sous
//   le préfixe EIP-191, ML-DSA-65 sans contexte.
// - Lecture : `keyHashOf(address)` rend keccak256 de la clé liée, ou 32
//   octets nuls.
//
// Ce module ne garde aucune clé : il reçoit une graine de 32 octets. L'outil
// de référence sert le développement et la confrontation des sorties ; la
// garde d'une clé de production n'est pas son objet.

import { createHash } from "node:crypto";
import { Interface, SigningKey, concat, encodeRlp, getAddress, getBytes, hashMessage, hexlify, keccak256, recoverAddress, toBeHex, toUtf8Bytes, zeroPadValue } from "ethers";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const TYPE_ENVELOPPE_PQ = 0x4e;
export const CONTEXTE_ENVELOPPE_PQ = "noor/v1/pqtx";
export const DOMAINE_LIAISON_PQ = "NOORCHAIN pq bind v1";
export const REGISTRE_PQ = "0x00000000000000000000004e4f4f525051524547";
export const TAILLE_GRAINE_PQ = 32;
export const TAILLE_CLE_PQ = 1952;
export const TAILLE_SIGNATURE_PQ = 3309;

const ABI = new Interface([
  "function bind(address who, bytes pqPub, bytes secpSig, bytes pqSig)",
  "function keyHashOf(address who) view returns (bytes32)",
]);

function paire(graine) {
  if (!(graine instanceof Uint8Array) || graine.length !== TAILLE_GRAINE_PQ) throw new TypeError(`graine post-quantique : ${TAILLE_GRAINE_PQ} octets attendus`);
  return ml_dsa65.keygen(Uint8Array.from(graine));
}

/** Clé publique ML-DSA-65 (1 952 octets) de la graine. */
export function clePubliquePq(graine) {
  return paire(graine).publicKey;
}

/** Ce que `keyHashOf` rend pour un compte lié à la clé de cette graine : keccak256 de la clé publique (hexadécimal). */
export function condenseCle(graine) {
  return keccak256(clePubliquePq(graine));
}

/** Transaction signée (hexadécimal) sous son enveloppe, en hexadécimal. */
export function envelopperTransaction(rawTransaction, graine) {
  const brute = getBytes(rawTransaction);
  if (brute.length < 2) throw new TypeError("transaction signée vide");
  if (brute[0] === TYPE_ENVELOPPE_PQ) throw new Error("transaction déjà enveloppée");
  const signature = ml_dsa65.sign(getBytes(keccak256(brute)), paire(graine).secretKey, { context: toUtf8Bytes(CONTEXTE_ENVELOPPE_PQ) });
  return concat([toBeHex(TYPE_ENVELOPPE_PQ, 1), encodeRlp([hexlify(brute), hexlify(signature)])]);
}

/** Condensé de liaison (hexadécimal, 32 octets). */
export function condenseLiaison(evmChainId, adresse, clePublique) {
  return keccak256(concat([toUtf8Bytes(DOMAINE_LIAISON_PQ), toBeHex(BigInt(evmChainId), 8), zeroPadValue(adresse, 20), keccak256(clePublique)]));
}

/** `{ to, data }` de l'appel `bind` d'un compte : `clePrivee` (secp256k1, hexadécimal) et `graine` signent le condensé. */
export function appelLiaison({ evmChainId, adresse, clePrivee, graine }) {
  const publique = clePubliquePq(graine);
  const condense = condenseLiaison(evmChainId, adresse, publique);
  const s = new SigningKey(clePrivee).sign(hashMessage(getBytes(condense)));
  const secp = concat([s.r, s.s, toBeHex(s.v, 1)]);
  const pq = ml_dsa65.sign(getBytes(condense), paire(graine).secretKey);
  return { to: REGISTRE_PQ, data: ABI.encodeFunctionData("bind", [adresse, publique, secp, pq]) };
}

/**
 * Vérifie, hors ligne, les données d'appel d'une liaison `bind` qu'un relais
 * porte pour `adresse` (complément du 2026-12-29) : décodage ABI, réencodage
 * identique, `who` égal à `adresse`, signature secp256k1 (EIP-191) et
 * signature ML-DSA-65 du condensé de liaison. Rend `{ ok: true, to, data,
 * condense_cle }` ou `{ ok: false, detail }`.
 */
export function verifierAppelLiaison({ evmChainId, adresse, data }) {
  const refus = (detail) => ({ ok: false, detail });
  let who, publique, secp, pq;
  try {
    [who, publique, secp, pq] = ABI.decodeFunctionData("bind", data);
    if (ABI.encodeFunctionData("bind", [who, publique, secp, pq]) !== String(data).toLowerCase()) return refus("encodage différent de celui de bind(who, pqPub, secpSig, pqSig)");
  } catch {
    return refus("données d'appel illisibles");
  }
  const cle = getBytes(publique);
  const s = getBytes(secp);
  const sig = getBytes(pq);
  if (cle.length !== TAILLE_CLE_PQ || s.length !== 65 || sig.length !== TAILLE_SIGNATURE_PQ) return refus("longueur de la clé ou d'une signature");
  let attendue;
  try {
    attendue = getAddress(adresse);
  } catch {
    return refus("adresse attendue illisible");
  }
  if (who !== attendue) return refus("la liaison est celle d'une autre adresse");
  const condense = condenseLiaison(evmChainId, attendue, cle);
  let signataire;
  try {
    signataire = recoverAddress(hashMessage(getBytes(condense)), { r: hexlify(s.subarray(0, 32)), s: hexlify(s.subarray(32, 64)), v: s[64] });
  } catch {
    return refus("signature secp256k1 illisible");
  }
  if (signataire !== attendue) return refus("signature secp256k1 du condensé de liaison : elle n'est pas celle de l'adresse");
  let bonne = false;
  try {
    bonne = ml_dsa65.verify(sig, getBytes(condense), cle) === true;
  } catch {
    bonne = false;
  }
  if (!bonne) return refus("signature ML-DSA-65 du condensé de liaison invalide");
  return { ok: true, to: REGISTRE_PQ, data: String(data).toLowerCase(), condense_cle: keccak256(cle) };
}

/** `{ to, data }` de la lecture `keyHashOf(adresse)` pour `eth_call`. */
export function appelCleLiee(adresse) {
  return { to: REGISTRE_PQ, data: ABI.encodeFunctionData("keyHashOf", [adresse]) };
}

/** État de la liaison d'après le retour de `keyHashOf` : `liee` (à la clé de cette graine), `absente` ou `autre`. */
export function etatLiaison(retour, graine) {
  if (typeof retour !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(retour)) throw new TypeError("keyHashOf : 32 octets attendus");
  if (/^0x0+$/.test(retour)) return "absente";
  return retour.toLowerCase() === keccak256(clePubliquePq(graine)) ? "liee" : "autre";
}

/**
 * Source de graines d'un document `{ "version": 0, "seeds": { "<adresse en
 * minuscules>": "<64 hexadécimaux>" }, "development_label": "<libellé>" |
 * null }` : rend `(adresse) → Uint8Array(32) | null`. `development_label`,
 * admis sur une instance de développement seulement, donne à toute adresse
 * absente de `seeds` la graine de TEST SHA-256(libellé ‖ adresse en
 * minuscules), valeur publique.
 */
export function lireGraines(document, { developpement = false } = {}) {
  const d = document;
  if (d === null || typeof d !== "object" || Array.isArray(d) || d.version !== 0) throw new TypeError("graines post-quantiques : document { version: 0, seeds } attendu");
  const inconnu = Object.keys(d).find((k) => !["version", "seeds", "development_label"].includes(k));
  if (inconnu) throw new TypeError(`graines post-quantiques : membre inconnu ${inconnu}`);
  const seeds = d.seeds ?? {};
  if (seeds === null || typeof seeds !== "object" || Array.isArray(seeds)) throw new TypeError("graines post-quantiques : seeds doit être un objet");
  const table = new Map();
  for (const [adresse, graine] of Object.entries(seeds)) {
    if (!/^0x[0-9a-f]{40}$/.test(adresse)) throw new TypeError("graines post-quantiques : adresse de 20 octets en hexadécimal minuscule attendue");
    if (typeof graine !== "string" || !/^[0-9a-f]{64}$/.test(graine)) throw new TypeError(`graines post-quantiques : graine de ${adresse} : 64 hexadécimaux minuscules attendus`);
    table.set(adresse, Uint8Array.from(Buffer.from(graine, "hex")));
  }
  const libelle = d.development_label ?? null;
  if (libelle !== null && (typeof libelle !== "string" || libelle.length === 0)) throw new TypeError("graines post-quantiques : development_label doit être une chaîne non vide ou null");
  if (libelle !== null && !developpement) throw new TypeError("graines post-quantiques : development_label n'est admis que sur une instance de développement");
  return (adresse) => {
    const a = String(adresse).toLowerCase();
    if (table.has(a)) return Uint8Array.from(table.get(a));
    return libelle !== null && /^0x[0-9a-f]{40}$/.test(a) ? Uint8Array.from(createHash("sha256").update(`${libelle}${a}`, "utf8").digest()) : null;
  };
}

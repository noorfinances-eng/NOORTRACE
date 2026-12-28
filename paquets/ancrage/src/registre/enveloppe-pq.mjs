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

import { keccak256 } from "@noortrace/noyau";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { concatener, entierVersOctets, estOctets, hexVersOctets, octetsVersHex, rlpListe, rlpOctets, utf8Octets, ErreurRlp, decoderRlp } from "./octets.mjs";
import { hachageSigne } from "./encodage.mjs";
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
export async function appelLiaisonPq({ evmChainId, signataire, graine }) {
  const adresse = signataire.adresse();
  const cle = clePubliquePq(graine);
  const condense = condenseLiaisonPq(evmChainId, adresse, cle);
  const s = await signataire.signerCondense(hachageSigne(condense));
  const secp = concatener(hexVersOctets(s.r, 32), hexVersOctets(s.s, 32), Uint8Array.of(Number(s.v)));
  const pq = ml_dsa65.sign(condense, ml_dsa65.keygen(graineDe(graine)).secretKey);
  const q = [queue(cle), queue(secp), queue(pq)];
  const tete = 4 * 32;
  const data = concatener(
    SELECTEUR_BIND, concatener(new Uint8Array(12), hexVersOctets(adresse, 20)),
    mot(tete), mot(tete + q[0].length), mot(tete + q[0].length + q[1].length), ...q,
  );
  return { to: REGISTRE_PQ, data, condense: octetsVersHex(condense), cle_publique: octetsVersHex(cle) };
}

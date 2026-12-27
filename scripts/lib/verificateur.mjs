// Vérificateur de dossier v0 (spec/CT-6-verificateur.md) : réunit les huit
// contrôles de l'architecture et produit le rapport, l'énoncé et la borne.
//
// Ce module est le cœur de l'implémentation de référence JavaScript ;
// scripts/verify/dossier.mjs n'en est que la ligne de commande (lecture bornée
// des fichiers, options, sortie). Il ne touche ni au réseau, ni au système de
// fichiers, ni à l'horloge du système (EX-3.2, EX-3.3) : les octets lui sont
// remis par l'appelant.
//
//   contrôles 1, 2, 3, 6, 7 : vérifications D-1 à A-4 de CT-1 §11.4, reprises
//                             sans changement de scripts/lib/journal.mjs ;
//   contrôle 4              : T-1 à T-11, scripts/lib/horodatage.mjs ;
//   contrôle 5              : O-1 à O-7, scripts/lib/ots.mjs ;
//   contrôle 8              : R-1 à R-11 et N-4, scripts/lib/registre.mjs ;
//   K-1 à K-9 (révision 0.2) : partie points-de-controle.json (CT-1 §11.4) ;
//                             K-1 à K-6 par journal.mjs, K-7 à K-9 ici, sur
//                             checkpoint_hash, avec horodatage.mjs, registre.mjs
//                             et ots.mjs (CT-6 §9.9, §10.9, §11.9) ;
//   AT-1 à AT-7 (révision 0.3) : partie attestation-perimetre.json (CT-1 §11.4,
//                             révision 0.4), par journal.mjs et securite.mjs ;
//                             rangées sous les contrôles 7 et 6 sans effet sur
//                             leur statut ni sur le verdict (CT-6 §5.5) ;
//   N-3                     : clés de cles.json contre celles du fichier d'ancres ;
//   N-1, N-2                : conformité du fichier d'ancres et du fichier
//                             d'en-têtes (code 2 en cas de défaut).
//
// Puis : statut de chaque contrôle (EX-6.4, EX-6.5 et les règles propres
// EX-9.18, EX-10.12, EX-11.20), verdict (EX-6.7), énoncé (EX-6.8, EX-6.9),
// borne (EX-6.12), faits (EX-6.13, EX-6.17, EX-6.20), fragments FK et FP de
// l'énoncé (EX-6.16, EX-6.19), rapport JSON (section 8.6, schéma
// rapport-verification-v0) et rapport lisible en français ou en anglais
// (section 8.5).

import crypto from "node:crypto";
import * as J from "./journal.mjs";
import * as H from "./horodatage.mjs";
import * as O from "./ots.mjs";
import * as R from "./registre.mjs";
import * as S from "./securite.mjs";

// ---------------------------------------------------------------------------
// Constantes
// ---------------------------------------------------------------------------

export const NOM_VERIFICATEUR = "scripts/verify/dossier.mjs";
export const VERSION_VERIFICATEUR = "0.1.0";
export const FORMAT_RAPPORT = "noortrace/rapport-verification";

export const ID_SCHEMA_ANCRES = "https://noortrace.example/schemas/v0/ancres-confiance.schema.json";
export const ID_SCHEMA_ENTETES = "https://noortrace.example/schemas/v0/entetes-bitcoin.schema.json";
export const ID_SCHEMA_RAPPORT = "https://noortrace.example/schemas/v0/rapport-verification.schema.json";

/** Fichiers de spec/schemas employés par le vérificateur, avec leur $id. */
export const FICHIERS_SCHEMAS = [
  { fichier: "evenement-v0.schema.json", id: J.ID_SCHEMA_EVENEMENT },
  { fichier: "manifeste-v0.schema.json", id: J.ID_SCHEMA_MANIFESTE },
  { fichier: "dossier-v0.schema.json", id: J.ID_SCHEMA_DOSSIER },
  { fichier: "point-de-controle-v0.schema.json", id: J.ID_SCHEMA_POINT_DE_CONTROLE },
  { fichier: "attestation-perimetre-v0.schema.json", id: J.ID_SCHEMA_ATTESTATION_PERIMETRE },
  { fichier: "registre-v0.schema.json", id: R.ID_SCHEMA_REGISTRE },
  { fichier: "validateurs-v0.schema.json", id: R.ID_SCHEMA_VALIDATEURS },
  { fichier: "ancres-confiance-v0.schema.json", id: ID_SCHEMA_ANCRES },
  { fichier: "entetes-bitcoin-v0.schema.json", id: ID_SCHEMA_ENTETES },
  { fichier: "rapport-verification-v0.schema.json", id: ID_SCHEMA_RAPPORT },
];

// --- Pièces d'essai (CT-6 section 6.10, complément du 2026-11-19, décision du porteur) -------------------------
// Valeurs exactes qui désignent une pièce d'essai (EX-6.23), détails d'EX-6.24, et contrôles réussis sans valeur de
// preuve calculés d'après le seul rapport (EX-6.25). Aucune pièce n'est reconnue d'après un nom ou un texte libre.

/** SHA-256 du DER des certificats d'essai : seize de spec/vecteurs/ct-6/rfc3161/cles/, AC d'exemple de 12.3. */
export const CERTIFICATS_ESSAI = new Set([
  "0x56ae2b379606d0aee499f5d790f35cc9a41ee6dbc63e511f5f2c5ac73399b568",
  "0xf9e8f8ac115234297bfd817696c83a4eab398ee1c028931d09b34be6b4335037",
  "0xf34bca8cb29c2632ec209abf39fb912c0eaadc7bbf237deaeb41e51310f98739",
  "0x77be4a251aa3cdd0ce67e07eb4b3be46b906d9f10a1687a22d8f4a2cc13ef078",
  "0x243795c7795d2372773329da9efba1de71ddf175d0f0d5ec9b744618e62e7327",
  "0xb3bed2e9b5a52e4a9423dc420194d2c1b0b090bb625fac40e14ed07d3200f597",
  "0x8bcda2d914e55fe43e07f96102b2ebfee03cba768c55f18dace7f295a3c93332",
  "0xa39159bef83a32855479074287e8030987fc103259c63eac85437c860a7f7e6e",
  "0x3b2070b9e823b69157f06e7ab4c8d2f8d43e6e1e9033b4280a0ac6d57c3580bd",
  "0xe91135578a497e9f25f34c961e1b860e844f9a15bdf657e08e255c820699d002",
  "0xe1d773f9b29af5614c521969b98ffdcb3a484ec98e2f2ff843f001c637d89d3a",
  "0x08666cf01c0ef9fc7bc5279264c186a414fe5774cb05280931c3ec9e53c66b14",
  "0x17b014380b0c82f5a903597ff629c3605625d621588098c62fc48c5f0fee5123",
  "0x3ac1e377b94a494fabfe27654bec6917ebe83ab5dc75a7642f74ff8966173a9b",
  "0x69ada0c156e7ecd5b363da0a77b947e550368832e02c535cfe991b5b02041e84",
  "0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9",
  "0x89873f3fcb40f2b42c29e5457dea05ef5e41281451afccbec2934a80eb7a5539",
]);

/** Identifiants BFT de registre d'essai : le réseau de développement de CT-4. */
export const CHAINES_ESSAI = new Set(["noortrace-2124-dev"]);

/** Clés publiques Ed25519 d'enregistreur d'essai : rec-test-01 à rec-test-03. */
export const CLES_ENREGISTREUR_ESSAI = new Set([
  "0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045",
  "0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3",
  "0x7fcebb9e8efd62d13a17c830ad33739c1de7fe9f1458701cb739ae15e9e62cd6",
]);

/** Clés de chaîne d'essai : celles de rec-test-01 à rec-test-03. */
export const CLES_CHAINE_ESSAI = new Set(["0xaa2a59656361352e96ef2eed355316ef8b29dab7", "0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49", "0xe2bdcef6264103ab6c88fa3c1b5a2ceacd995b22"]);

/** Adresses d'approbateur d'essai : comptes 0 à 19 du mnémonique Hardhat par défaut. */
export const APPROBATEURS_ESSAI = new Set([
  "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
  "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
  "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
  "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
  "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65",
  "0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc",
  "0x976ea74026e726554db657fa54763abd0c3a0aa9",
  "0x14dc79964da2c08b23698b3d3cc7ca32193d9955",
  "0x23618e81e3f5cdf7f54c3d65f7fbc0abf5b21e8f",
  "0xa0ee7a142d267c1f36714e4a8f75612f20a79720",
  "0xbcd4042de499d14e55001ccbb24a551f3b954096",
  "0x71be63f3384f5fb98995898a86b02fb2426c5788",
  "0xfabb0ac9d68b0b445fb7357272ff202c5651694a",
  "0x1cbd3b2770909d4e10f157cabc84c7264073c9ec",
  "0xdf3e18d64bc6a983f673ab319ccae4f1a57c7097",
  "0xcd3b766ccdd6ae721141f452c550ca635964ce71",
  "0x2546bcd3c84621e976d8185a91a922ae77ecec30",
  "0xbda5747bfd65f08deb54cb465eb87d40e51b197e",
  "0xdd2fd4581271e230360230f9337d5c0430bf44c0",
  "0x8626f6940e2eb28930efb4cef49b2d1f2c9c1199",
]);

const minuscule = (v) => (typeof v === "string" ? v.toLowerCase() : v);
export const estCertificatEssai = (sha256Hex) => CERTIFICATS_ESSAI.has(minuscule(sha256Hex));
export const estChaineEssai = (chainId) => typeof chainId === "string" && CHAINES_ESSAI.has(chainId);
export const estCleEnregistreurEssai = (publicKey) => CLES_ENREGISTREUR_ESSAI.has(minuscule(publicKey));
export const estCleChaineEssai = (chainKey) => CLES_CHAINE_ESSAI.has(minuscule(chainKey));
export const estApprobateurEssai = (adresse) => APPROBATEURS_ESSAI.has(minuscule(adresse));

/** Identifiants des avertissements de pièce d'essai (EX-6.24) : un seul suffit à rendre le verdict `incomplet` (EX-6.26). */
export const AVERTISSEMENTS_ESSAI = Object.freeze(new Set(["AV-O-3", "AV-T-5", "AV-R-4", "AV-N-1", "AV-N-2"]));
export const estAvertissementEssai = (id) => AVERTISSEMENTS_ESSAI.has(id);
/** Valeurs de `incomplete_reasons` (EX-8.12), dans leur ordre. */
export const RAISONS_INCOMPLET = Object.freeze(["exigence_non_remplie", "piece_essai", "confiance_non_ancree"]);

/**
 * Confiance non ancrée (EX-6.26, complément du 2026-12-27 ; audit du 2026-12-01, constats V-1 et V-2) : ce
 * que le réviseur n'a pas fourni lui-même. Rend les numéros des contrôles non exécutés faute d'ancre
 * (`ancre_absente`) et dit si une clé d'enregistreur du contrôle 6 réussi vient du dossier seul (ni ancres, ni registre).
 * Lu sur le rapport, comme `controlesSansValeur`.
 */
export function confianceNonAncree(r) {
  const controles = r.controls.filter((c) => c.status === "non_execute" && c.reason === "ancre_absente").map((c) => c.number);
  const k = r.facts?.recorder_keys ?? null;
  const cles_du_dossier = Boolean(k) && (k.event_key_source === "dossier" || k.manifest_key_source === "dossier");
  return { controles, cles_du_dossier, vrai: controles.length > 0 || cles_du_dossier };
}

const SANS_VALEUR = " : clé d'essai publiée, sans valeur de preuve hors des essais";
/** Mention qui suit, dans l'énoncé, chaque pièce d'essai qu'il nomme (EX-6.8, complément du 2026-11-23). */
export const MENTION_ESSAI = Object.freeze({ fr: " (pièce d'essai, sans valeur de preuve hors des essais)", en: " (test piece, no evidential value outside tests)" });

/** Détails d'EX-6.24, dans les deux langues. */
export const detailsEssai = {
  autorite: (nom, sha) => ({ fr: `autorité ${nom} : certificat d'essai ${sha}, sans valeur de preuve hors des essais`, en: `authority ${nom}: test certificate ${sha}, no evidential value outside tests` }),
  registre: (chainId) => ({ fr: `registre ${chainId} : réseau de développement, sans valeur de preuve hors des essais`, en: `registry ${chainId}: development network, no evidential value outside tests` }),
  cle: (keyId, role) => ({
    fr: `clé d'enregistreur ${keyId} (${{ evenement: "événement", manifeste: "manifeste", point: "point de contrôle" }[role]})${SANS_VALEUR}`,
    en: `recorder key ${keyId} (${{ evenement: "event", manifeste: "manifest", point: "checkpoint" }[role]}): published test key, no evidential value outside tests`,
  }),
  cleChaine: (chainKey, keyId) => ({ fr: `clé de chaîne ${chainKey} de ${keyId}${SANS_VALEUR}`, en: `chain key ${chainKey} of ${keyId}: published test key, no evidential value outside tests` }),
  approbateur: (adresse) => ({ fr: `approbateur ${adresse} : compte d'essai publié, sans valeur de preuve hors des essais`, en: `approver ${adresse}: published test account, no evidential value outside tests` }),
};

/**
 * Contrôles réussis sans valeur de preuve (EX-6.25), d'après le rapport seul :
 * `controls`, `warnings` ({id, check}) et `facts.approval`. Rend les numéros,
 * croissants.
 */
export function controlesSansValeur({ controls, warnings, facts }) {
  const a = (id, checks) => warnings.some((w) => w.id === id && checks.includes(w.check));
  const reussi = (n) => controls.some((c) => c.number === n && c.status === "reussi");
  const out = [];
  if (reussi(4) && a("AV-T-5", ["T-7"])) out.push(4);
  if (reussi(5) && a("AV-O-3", ["O-5"])) out.push(5);
  if (reussi(6) && a("AV-N-1", ["E-8", "P-5"])) out.push(6);
  if (reussi(7) && warnings.some((w) => w.id === "AV-N-2") && facts?.approval) {
    const horsListe = new Set(facts.approval.approvers.map(minuscule).filter((x) => !APPROBATEURS_ESSAI.has(x)));
    if (horsListe.size < facts.approval.required) out.push(7);
  }
  if (reussi(8) && (a("AV-R-4", ["R-4"]) || a("AV-N-1", ["N-4"]))) out.push(8);
  return out;
}

/** Seuil d'AV-K-4 (CT-6 §7.9) : écart, en secondes, entre la borne du jeton du point et checkpoint_ts au-delà duquel le rapport avertit. */
export const SEUIL_AV_K4_S = 3600;
const KIO = 1024;
const MIO = 1024 * 1024;

/** Limites de lecture (EX-4.13). */
export const LIMITES = {
  index: 1 * MIO,
  partieCT1: 16 * MIO,
  pointsDeControle: 1 * MIO,
  attestationPerimetre: 4 * MIO,
  jeton: 64 * KIO,
  ots: 256 * KIO,
  registre: 64 * MIO,
  certificat: 64 * MIO,
  validateurs: 1 * MIO,
  entetes: 64 * MIO,
  nombreEntetes: O.BORNES.entetes,
  secondManifeste: 1 * MIO,
  ancres: 16 * MIO,
  piece: 1024 * MIO,
  profondeurJSON: 128,
};

/** Limite de lecture de chaque fichier du dossier (dossier.json, les douze parties, la treizième et la quatorzième facultatives). */
export function limiteFichier(fichier) {
  switch (fichier) {
    case "dossier.json":
      return LIMITES.index;
    case J.PARTIE_POINTS_DE_CONTROLE.file:
      return LIMITES.pointsDeControle;
    case J.PARTIE_ATTESTATION_PERIMETRE.file:
      return LIMITES.attestationPerimetre;
    case "jeton-rfc3161.der":
      return LIMITES.jeton;
    case "preuve.ots":
      return LIMITES.ots;
    case "registre.json":
      return LIMITES.registre;
    case "certificat-commit.json":
      return LIMITES.certificat;
    case "validateurs.json":
      return LIMITES.validateurs;
    default:
      return LIMITES.partieCT1;
  }
}

/** Les fichiers qu'un dossier peut contenir : dossier.json, les douze parties, la treizième et la quatorzième facultatives (CT-1 §11.1, révisions 0.3 et 0.4). Tout autre fichier est ignoré (EX-4.1). */
export const FICHIERS_DOSSIER = ["dossier.json", ...J.PARTIES_DOSSIER.map((p) => p.file), J.PARTIE_POINTS_DE_CONTROLE.file, J.PARTIE_ATTESTATION_PERIMETRE.file];

/** Motif du base64 canonique (schéma dossier-v0, $defs/base64 ; EX-4.14). */
const RE_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Décodage strict d'un base64 (EX-4.14) : alphabet standard et remplissage du
 * motif du schéma, bits de bourrage nuls et remplissage canonique (le réencodage
 * rend le même texte), au plus `limite` octets décodés. Rend un Buffer ou null.
 */
export function decoderBase64Canonique(texte, limite = Infinity) {
  if (typeof texte !== "string" || texte.length < 4 || !RE_BASE64.test(texte)) return null;
  const octets = Buffer.from(texte, "base64");
  if (octets.toString("base64") !== texte) return null;
  if (octets.length > limite) return null;
  return octets;
}

/** Ordre des raisons d'un contrôle non exécuté (EX-6.5). */
const ORDRE_RAISONS = ["prerequis_en_echec", "hors_perimetre_version", "partie_absente", "ancre_absente"];

/** Contrôles servis par chaque vérification de CT-1 (table 5.1 ; P-3 sert 2 et 3, P-5 sert 3 et 6). */
const CONTROLES_CT1 = {
  "D-1": [], "D-2": [],
  "E-1": [1], "E-2": [1], "E-3": [1], "E-4": [1], "E-5": [7], "E-6": [1], "E-7": [1], "E-8": [6], "E-9": [7], "E-10": [6], "E-11": [6],
  "C-1": [2], "C-2": [2], "C-3": [6],
  "M-1": [3], "M-2": [3], "M-3": [3],
  "P-1": [3], "P-2": [3], "P-3": [2, 3], "P-4": [3], "P-5": [3, 6],
  "A-1": [7], "A-2": [7], "A-3": [7], "A-4": [7],
  "K-1": [3], "K-2": [3], "K-3": [6], "K-4": [3], "K-5": [3], "K-6": [2], "K-7": [4], "K-8": [8], "K-9": [5],
};

/** Vérifications K- (révision 0.2) rattachées à chaque contrôle (EX-5.7), dans l'ordre du rapport. */
const VERIFICATIONS_K = { 2: ["K-6"], 3: ["K-1", "K-2", "K-4", "K-5"], 4: ["K-7"], 5: ["K-9"], 6: ["K-3"], 8: ["K-8"] };

/** Vérifications de CT-1 de chaque contrôle (table 5.1). */
const VERIFICATIONS_CT1 = {
  1: ["E-1", "E-2", "E-3", "E-4", "E-6", "E-7"],
  2: ["C-1", "C-2", "P-3"],
  3: ["M-1", "M-2", "M-3", "P-1", "P-2", "P-3", "P-4", "P-5"],
  6: ["E-8", "E-10", "E-11", "C-3", "P-5"],
  7: ["E-5", "E-9", "A-1", "A-2", "A-3", "A-4"],
};

const T = (fr, en = fr) => ({ fr, en });

/** Libellés des huit contrôles (section 8.4). */
export const LIBELLES_CONTROLES = {
  1: T("hachage canonique de l'événement", "canonical hash of the event"),
  2: T("chaînage avec les voisins", "chaining with the neighbours"),
  3: T("inclusion dans la racine du manifeste", "inclusion in the manifest root"),
  4: T("jeton d'horodatage RFC 3161 sur periodHash", "RFC 3161 time-stamp token on periodHash"),
  5: T("preuve OpenTimestamps et en-têtes Bitcoin", "OpenTimestamps proof and Bitcoin headers"),
  6: T("signatures de l'enregistreur", "recorder signatures"),
  7: T("signatures des approbateurs et seuil", "approver signatures and threshold"),
  8: T("inclusion au registre, bloc certifié par un quorum", "registry inclusion, quorum-certified block"),
};

/** Libellés anglais des vérifications de CT-1 (la table 11.4 de CT-1 n'a pas de version anglaise, section 8.4). */
const LIBELLES_CT1_EN = {
  "D-1": "dossier.json index conforms to the schema, event.seq and event.hash equal to those of evenement.json",
  "D-2": "SHA-256 of each present part equal to the index; absent parts really absent, with a reason",
  "E-1": "each event conforms to evenement-v0.schema.json",
  "E-2": "canonical form computable (integers only, well-formed strings, no duplicate key)",
  "E-3": "reserved tool among the four names; fields consistent with the kind of event",
  "E-4": "every redacted reference comes with a non-null policy.redaction",
  "E-5": "approvers and signatures of the same length; approval.ticket = policy.ticket",
  "E-6": "every inline reference checks sha256 = SHA-256(JCS(value)) and length",
  "E-7": "hash recomputed from the object equal to hash",
  "E-8": "cles.json usable (schema, org_id and journal_id of the event, unique key_id and public_key, valid_to >= valid_from); Ed25519 sig valid under the public key recorder_key_id of cles.json",
  "E-9": "address recovered from each EIP-191 signature equal to approvers[i]; canonical signature",
  "E-10": "rotation event consistent with the envelope, new_key_id different from old_key_id, valid counter-signature, key and validity announced in cles.json equal (new valid_from = old valid_to = ts)",
  "E-11": "ts of each event within the announced validity of the key that signs it (bounds included; key absent: not run, E-8 carries the failure)",
  "C-1": "voisins.json: envelope { version, previous, next }; contiguous seq, non-decreasing ts, identical org_id and journal_id",
  "C-2": "prev_hash = recomputed hash of the previous event; next.prev_hash = recomputed hash of the event; prev_hash null iff seq = 1",
  "C-3": "recorder_key_id constant between neighbours, except after a rotation (new_key_id)",
  "M-1": "chemin.leaf_hash = SHA-256(0x00 || recomputed hash)",
  "M-2": "RFC 9162 inclusion algorithm on (leaf_hash, leaf_index, tree_size, path) gives chemin.root",
  "M-3": "chemin.root = manifeste.root; tree_size = count; leaf_index = seq - first_seq",
  "P-1": "manifest conforms to the schema; period_end = period_start + 3600; count = last_seq - first_seq + 1; org_id and journal_id of the event",
  "P-2": "first_seq <= seq <= last_seq and period_start <= ts < period_end for the proven event",
  "P-3": "neighbours of the period within its time bounds; neighbour outside the period at first_seq - 1 (ts < period_start) or last_seq + 1 (ts >= period_end), otherwise truncated manifest",
  "P-4": "root null iff count = 0; count >= 1 in a dossier",
  "P-5": "recomputed periodHash = manifeste.sig.period_hash; signature valid under the key of cles.json; consistent key; generated_at within its validity (cles.json unusable: not run)",
  "A-1": "approbations.json present iff approval is not null; equal ticket and request_hash",
  "A-2": "each approval event is a decision (E-1 to E-11) whose approval and arguments.value match the proven event; decision before the relayed call (seq, approval.at <= ts); a proven decision is in events",
  "A-3": "distinct approvers, members of the declared set, at least as many as required; threshold consistent with the set",
  "A-4": "request_hash = recomputed hash of the request event (status retenue) when it is in the dossier",
  "K-1": "points-de-controle.json conforms to the schema (the checkpoint against point-de-controle-v0.schema.json); org_id and journal_id of the event; period_start of the manifest; 1 <= tree_size <= count; last_seq = first_seq + tree_size - 1; non-null root; checkpoint_ts >= period_start",
  "K-2": "recomputed checkpointHash (SHA-256(P_K || JCS(checkpoint without sig))) equal to checkpoint_hash",
  "K-3": "checkpoint sig valid under the public key key_id of cles.json, over P_SK || C_K; checkpoint_ts within the validity of the key (cles.json unusable: not run, E-8 carries the failure; key absent: failure)",
  "K-4": "coverage: chemin.leaf_index < tree_size and ts of the proven event <= checkpoint_ts",
  "K-5": "consistency: first_size = tree_size, second_size = count, first_root = checkpoint root, second_root = manifest root; RFC 9162 §2.1.4 consistency algorithm accepted",
  "K-6": "last_hash = recomputed hash of event last_seq when it is in the dossier (proven event or neighbour); otherwise cannot be checked, reported",
  "K-7": "anchors.rfc3161 not null: token decoded (canonical base64) then T-1 to T-11 of CT-6 on checkpoint_hash; null: not run, anchor absent",
  "K-8": "anchors.registry not null: fingerprint = keccak256(org_id || journal_id || checkpoint_hash), checkpoint doc_type, contract of the anchors file, inclusion by the R- checks of CT-6; null: not run, anchor absent",
  "K-9": "anchors.ots not null: proof decoded (canonical base64) then O-1 to O-7 of CT-6 on checkpoint_hash; null: not run, anchor absent",
};

/** Libellés des vérifications R- (table 11.4) et N- (table 12.4). */
const LIBELLES_R_N = {
  "R-1": T("parties conformes et appariées", "parts well-formed and matched"),
  "R-2": T("jeu de validateurs de l'ancre", "validator set of the anchor"),
  "R-3": T("cohérence de validateurs.json", "consistency of validateurs.json"),
  "R-4": T("identifiant de chaîne", "chain identifier"),
  "R-5": T("signatures et quorum", "signatures and quorum"),
  "R-6": T("hachage du bloc", "block hash"),
  "R-7": T("racine des reçus", "receipts root"),
  "R-8": T("contrat émetteur", "emitting contract"),
  "R-9": T("événement et valeurs de la période", "event and period values"),
  "R-10": T("inscriptions", "registrations"),
  "R-11": T("ancre d'un point de contrôle du journal", "anchor of a journal checkpoint"),
  "N-1": T("fichier d'ancres", "anchors file"),
  "N-2": T("fichier d'en-têtes", "headers file"),
  "N-3": T("clés d'enregistreur", "recorder keys"),
  "N-4": T("clé de chaîne", "chain key"),
};

/** Libellé d'une vérification dans une langue. */
export function libelleVerification(id, langue = "fr") {
  if (S.LIBELLES_AT[id]) return S.LIBELLES_AT[id][langue];
  const ct1 = J.CONTROLES_DOSSIER.find((c) => c.id === id);
  if (ct1) return langue === "en" ? LIBELLES_CT1_EN[id] : ct1.libelle;
  const t = H.LIBELLES[id] ?? O.LIBELLES[id] ?? LIBELLES_R_N[id];
  return t ? t[langue] : id;
}

// ---------------------------------------------------------------------------
// Erreurs : entrée inutilisable (code 2)
// ---------------------------------------------------------------------------

/**
 * Entrée inutilisable (code 2, EX-4.10, EX-4.12) : `kind` est l'un des types
 * d'erreur de la section 8.6, `check` la vérification N- en cause ou null.
 * `message` est un texte { fr, en }.
 */
export class EntreeInutilisable extends Error {
  constructor(kind, message, check = null) {
    super(typeof message === "string" ? message : message.fr);
    this.kind = kind;
    this.texte = typeof message === "string" ? T(message) : message;
    this.check = check;
  }
}

// ---------------------------------------------------------------------------
// Outils
// ---------------------------------------------------------------------------

const estObjet = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const choisir = (t, langue) => (t === null || t === undefined ? null : typeof t === "string" ? t : t[langue]);
const nonVide = (s) => (typeof s === "string" && s.length > 0 ? s : null);
const RE_HEX32 = /^0x[0-9a-f]{64}$/;
const RE_HORODATAGE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;

/**
 * Instant RFC 3339 UTC d'un nombre de secondes UNIX, sans fraction (EX-6.11).
 * Calcul en BigInt, sans Date : aucune RangeError pour un entier que le schéma
 * du manifeste admet (jusqu'à 2^53 − 1), en lecture comme en JSON.
 */
export function instantUnix(secondes) {
  return R.instantRFC3339(secondes);
}

/** Joint une liste : « a, b et c » (fr) ou « a, b and c » (en). */
function joindreListe(liste, langue) {
  if (liste.length <= 1) return liste.join("");
  return liste.slice(0, -1).join(", ") + (langue === "en" ? " and " : " et ") + liste[liste.length - 1];
}

/** Profondeur d'imbrication d'un texte JSON (octets lus en latin1 : seuls les octets ASCII comptent). */
function profondeurOctets(octets) {
  return R.profondeurJSON(Buffer.from(octets).toString("latin1"));
}

/**
 * Analyse JSON stricte bornée en profondeur et en nombre de valeurs (une valeur
 * par 16 octets de la limite `limite` de l'entrée, au moins 4 096 : CT-6
 * EX-15.1, révision demandée) ; rend { valeur } ou { erreur }.
 */
export function lireJSONBorne(octets, langue = "fr", limite = octets.length) {
  if (profondeurOctets(octets) > LIMITES.profondeurJSON) return { erreur: T(`imbrication JSON de plus de ${LIMITES.profondeurJSON} niveaux`, `JSON nesting deeper than ${LIMITES.profondeurJSON} levels`) };
  try {
    return { valeur: J.analyserJSONStrict(octets, { valeursMax: J.valeursMaxPour(limite) }) };
  } catch (err) {
    return { erreur: T(`pas du JSON exploitable : ${err.message}`, `not usable JSON: ${err.message}`) };
  }
}

const resumerErreursSchema = (erreurs) => J.resumerErreurs(erreurs, 4).replace(/ ; … \((\d+) erreurs\)$/, " ; … ($1)");

/**
 * Neutralisation d'une chaîne issue d'une entrée avant son écriture sur un
 * terminal (rapport lisible, sortie d'erreur ; CT-6 §8.5, révision demandée
 * par la revue de sécurité, EX-8.6) : les caractères U+0000 à
 * U+001F, U+007F à U+009F, U+2028, U+2029, U+202A à U+202E, U+2066 à U+2069,
 * U+FEFF et tout substitut isolé sont remplacés par leur échappement
 * `\uXXXX` (hexadécimal minuscule). Le rapport JSON n'y passe pas : RFC 8259
 * §7 les échappe par construction. C'est le seul point d'échappement de la
 * référence : toute ligne du rapport lisible y passe.
 */
const RE_NEUTRALISER = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;
export function neutraliserTexte(texte) {
  return String(texte).replace(RE_NEUTRALISER, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

// ---------------------------------------------------------------------------
// N-1 et N-2 : fichier d'ancres et fichier d'en-têtes (section 12.4)
// ---------------------------------------------------------------------------

/**
 * N-1 (EX-12.2) sur des octets déjà lus dans la limite de 16 Mio : JSON
 * strict, schéma ancres-confiance-v0, cohérence (PEM lisibles, dates
 * existantes, noms d'autorités distincts, jeux de validateurs chargeables et
 * disjoints, triplets d'enregistreurs uniques). Rend l'objet d'ancres ou lève
 * EntreeInutilisable (ancres_inutilisables, N-1).
 */
export function controlerAncres(octets, schemas) {
  const refus = (fr, en) => {
    throw new EntreeInutilisable("ancres_inutilisables", T(`fichier d'ancres inutilisable : ${fr}`, `unusable anchors file: ${en}`), "N-1");
  };
  if (octets.length > LIMITES.ancres) refus(`${octets.length} octets, au-delà de la limite de ${LIMITES.ancres}`, `${octets.length} bytes, beyond the limit of ${LIMITES.ancres}`);
  const lu = lireJSONBorne(octets, "fr", LIMITES.ancres);
  if (lu.erreur) refus(lu.erreur.fr, lu.erreur.en);
  const ancres = lu.valeur;
  const erreurs = J.validerSchema(ancres, schemas[ID_SCHEMA_ANCRES], { registre: schemas });
  if (erreurs.length) refus(`non conforme à ancres-confiance-v0 : ${resumerErreursSchema(erreurs)}`, `does not conform to ancres-confiance-v0: ${resumerErreursSchema(erreurs)}`);
  const defauts = [];
  if (!horodatageExiste(ancres.prepared_at)) defauts.push(`/prepared_at : date inexistante (${ancres.prepared_at})`);
  defauts.push(...H.controlerAncresTsa(ancres));
  defauts.push(...R.defautsAncreRegistre(ancres.registry));
  const triplets = new Map();
  ancres.recorders.forEach((r, i) => {
    const k = `${r.org_id}|${r.journal_id}|${r.key_id}`;
    if (triplets.has(k)) defauts.push(`/recorders/${i} : (org_id, journal_id, key_id) déjà déclaré en /recorders/${triplets.get(k)}`);
    else triplets.set(k, i);
  });
  if (defauts.length) refus(defauts.join(" ; "), defauts.join("; "));
  return ancres;
}
const horodatageExiste = (v) => {
  const ms = Date.parse(v);
  return typeof v === "string" && !Number.isNaN(ms) && new Date(ms).toISOString() === v;
};

/**
 * N-2 (EX-12.3) sur des octets déjà lus dans la limite de 64 Mio : JSON
 * strict, au plus 200 000 en-têtes, schéma entetes-bitcoin-v0,
 * start_height + n − 1 < 2^32. Rend l'objet ou lève EntreeInutilisable
 * (taille_depassee ou entree_illisible, N-2).
 */
export function controlerEntetes(octets, schemas) {
  const refus = (kind, fr, en) => {
    throw new EntreeInutilisable(kind, T(`fichier d'en-têtes Bitcoin inutilisable : ${fr}`, `unusable Bitcoin headers file: ${en}`), "N-2");
  };
  if (octets.length > LIMITES.entetes) refus("taille_depassee", `${octets.length} octets, au-delà de la limite de ${LIMITES.entetes}`, `${octets.length} bytes, beyond the limit of ${LIMITES.entetes}`);
  const lu = lireJSONBorne(octets, "fr", LIMITES.entetes);
  if (lu.erreur) refus("entree_illisible", lu.erreur.fr, lu.erreur.en);
  const objet = lu.valeur;
  if (estObjet(objet) && Array.isArray(objet.headers) && objet.headers.length > LIMITES.nombreEntetes) refus("taille_depassee", `${objet.headers.length} en-têtes, au-delà de ${LIMITES.nombreEntetes}`, `${objet.headers.length} headers, beyond ${LIMITES.nombreEntetes}`);
  const erreurs = J.validerSchema(objet, schemas[ID_SCHEMA_ENTETES], { registre: schemas });
  if (erreurs.length) refus("entree_illisible", `non conforme à entetes-bitcoin-v0 : ${resumerErreursSchema(erreurs)}`, `does not conform to entetes-bitcoin-v0: ${resumerErreursSchema(erreurs)}`);
  const defauts = O.controlerEntetes(objet);
  if (defauts.length) refus("entree_illisible", defauts.join(" ; "), defauts.join("; "));
  return objet;
}

/**
 * Second manifeste (EX-4.7, EX-4.12) : au plus 1 Mio, JSON strict, schéma
 * manifeste-v0. Rend l'objet ou lève EntreeInutilisable.
 */
export function controlerSecondManifeste(octets, schemas) {
  const refus = (kind, fr, en) => {
    throw new EntreeInutilisable(kind, T(`second manifeste inutilisable : ${fr}`, `unusable second manifest: ${en}`));
  };
  if (octets.length > LIMITES.secondManifeste) refus("taille_depassee", `${octets.length} octets, au-delà de la limite de ${LIMITES.secondManifeste}`, `${octets.length} bytes, beyond the limit of ${LIMITES.secondManifeste}`);
  const lu = lireJSONBorne(octets, "fr", LIMITES.secondManifeste);
  if (lu.erreur) refus("entree_illisible", lu.erreur.fr, lu.erreur.en);
  const erreurs = J.validerSchema(lu.valeur, schemas[J.ID_SCHEMA_MANIFESTE], { registre: schemas });
  if (erreurs.length) refus("entree_illisible", `non conforme à manifeste-v0 : ${resumerErreursSchema(erreurs)}`, `does not conform to manifeste-v0: ${resumerErreursSchema(erreurs)}`);
  return lu.valeur;
}

// ---------------------------------------------------------------------------
// Traduction des détails de CT-1 (section 8.4)
// ---------------------------------------------------------------------------

const ROLES_EN = [
  [/^evenement : /, "event: "],
  [/^voisin précédent : /, "previous neighbour: "],
  [/^voisin suivant : /, "next neighbour: "],
  [/^approbation\[(\d+)\] : /, "approval[$1]: "],
];
const SEGMENTS_EN = [
  [/^dossier\.json conforme au schéma$/, "dossier.json conforms to the schema"],
  [/^hash (0x[0-9a-f]{64})$/, "hash $1"],
  [/^hash recalculé (0x[0-9a-f]+) différent de hash (\S+)$/, "recomputed hash $1 differs from hash $2"],
  [/^signature valide sous (\S+)$/, "valid signature under $1"],
  [/^signature invalide sous la clé (\S+) \((\S+)\)$/, "invalid signature under key $1 ($2)"],
  [/^clé (\S+) absente de cles\.json$/, "key $1 not in cles.json"],
  [/^previous (seq \d+|null), next (seq \d+|null)$/, "previous $1, next $2"],
  [/^chaînage avec les voisins fournis$/, "chaining with the given neighbours"],
  [/^clé (\S+) puis (\S+)$/, "key $1 then $2"],
  [/^clé (\S+)$/, "key $1"],
  [/^leaf_hash (0x[0-9a-f]+)$/, "leaf_hash $1"],
  [/^chemin de (\d+) nœud\(s\) mène à la racine \(indice (\d+), taille (\d+)\)$/, "path of $1 node(s) leads to the root (index $2, size $3)"],
  [/^chemin cohérent avec le manifeste$/, "path consistent with the manifest"],
  [/^période \[(\d+), (\d+)\), seq (\d+)\.\.(\d+)$/, "period [$1, $2), seq $3..$4"],
  [/^événement dans la période$/, "event within the period"],
  [/^voisins cohérents avec la période$/, "neighbours consistent with the period"],
  [/^count (\d+), racine (0x[0-9a-f]+)$/, "count $1, root $2"],
  [/^periodHash (0x[0-9a-f]+) signé par (\S+)$/, "periodHash $1 signed by $2"],
  [/^ticket (\S+)$/, "ticket $1"],
  [/^(\d+) événement\(s\) de décision cohérent\(s\)$/, "$1 consistent decision event(s)"],
  [/^(\d+) approbateur\(s\) distinct\(s\) sur un seuil de (\d+)\/(\d+)$/, "$1 distinct approver(s) for a threshold of $2/$3"],
  [/^événement de demande \(request_hash (0x[0-9a-f]+)\) absent du dossier : non vérifiable$/, "request event (request_hash $1) not in the dossier: cannot be checked"],
  [/^événement de demande seq (\d+) retenu, hash égal à request_hash$/, "request event seq $1 held, hash equal to request_hash"],
  [/^aucune approbation liée, partie absente avec sa raison$/, "no linked approval, part absent with its reason"],
  [/^aucune approbation liée$/, "no linked approval"],
  [/^index inexploitable$/, "unusable index"],
  [/^événement ou voisins inexploitables$/, "event or neighbours unusable"],
  [/^chemin\.json inexploitable$/, "chemin.json unusable"],
  [/^manifeste\.json inexploitable$/, "manifeste.json unusable"],
  [/^manifeste\.sig inexploitable$/, "manifeste.sig unusable"],
  [/^manifeste ou événement inexploitable$/, "manifest or event unusable"],
  [/^événement inexploitable$/, "event unusable"],
  [/^événement inexploitable \(objet attendu\)$/, "event unusable (object expected)"],
  [/^hash de l'événement incalculable$/, "hash of the event cannot be computed"],
  [/^forme canonique incalculable$/, "canonical form cannot be computed"],
  [/^aucun événement lisible$/, "no readable event"],
  [/^aucune clé publique fournie$/, "no public key given"],
  [/^aucune période de validité annoncée$/, "no validity period announced"],
  [/^approbations\.json absent ou inexploitable$/, "approbations.json absent or unusable"],
  [/^approval non nul mais approbations\.json absent ou inexploitable$/, "approval not null but approbations.json absent or unusable"],
  [/^cles\.json inexploitable \(E-8\) : signature du manifeste non vérifiable$/, "cles.json unusable (E-8): manifest signature cannot be checked"],
  [/^(\S+) déclaré présent mais absent du répertoire$/, "$1 declared present but missing from the directory"],
  [/^(\S+) déclaré absent mais présent dans le répertoire$/, "$1 declared absent but present in the directory"],
  [/^(\S+) : SHA-256 (0x[0-9a-f]+) différent de l'index (\S+)$/, "$1: SHA-256 $2 differs from the index $3"],
  [/^periodHash recalculé (0x[0-9a-f]+) différent de manifeste\.sig\.period_hash (\S+)$/, "recomputed periodHash $1 differs from manifeste.sig.period_hash $2"],
  [/^signature du manifeste invalide sous (\S+)$/, "invalid manifest signature under $1"],
  [/^chemin\.root (\S+) différent de manifeste\.root (\S+)$/, "chemin.root $1 differs from manifeste.root $2"],
  [/^(\d+) pièce\(s\) fournie\(s\) à part vérifiée\(s\)$/, "$1 piece(s) given separately checked"],
  [/^continuité avec le manifeste (précédent|suivant) \(periodHash (0x[0-9a-f]+)\) vérifiée$/, (_, sens, h) => `continuity with the ${sens === "précédent" ? "previous" : "next"} manifest (periodHash ${h}) checked`],
  // Vérifications K- (CT-1 révision 0.3, journal.mjs).
  [/^point de tree_size (\d+) \(seq (\d+)\.\.(\d+)\), checkpoint_ts (\S+)$/, "checkpoint of tree_size $1 (seq $2..$3), checkpoint_ts $4"],
  [/^partie absente$/, "part absent"],
  [/^événement ou manifeste inexploitable : relations du point non vérifiables$/, "event or manifest unusable: the checkpoint relations cannot be checked"],
  [/^checkpoint inexploitable$/, "checkpoint unusable"],
  [/^points-de-controle\.json inexploitable$/, "points-de-controle.json unusable"],
  [/^points-de-controle\.json absent du répertoire$/, "points-de-controle.json missing from the directory"],
  [/^org_id ou journal_id du point différents de ceux de l'événement$/, "org_id or journal_id of the checkpoint differ from the event's"],
  [/^period_start du point (\d+) différent de celui du manifeste (\d+)$/, "period_start of the checkpoint $1 differs from the manifest's $2"],
  [/^tree_size (\S+) hors de \[1, count = (\d+)\]$/, "tree_size $1 outside [1, count = $2]"],
  [/^last_seq (\S+) différent de first_seq \+ tree_size - 1 \((\S+)\)$/, "last_seq $1 differs from first_seq + tree_size - 1 ($2)"],
  [/^racine du point nulle$/, "null checkpoint root"],
  [/^checkpoint_ts (\S+) antérieur à period_start (\d+)$/, "checkpoint_ts $1 earlier than period_start $2"],
  [/^checkpointHash (0x[0-9a-f]{64})$/, "checkpointHash $1"],
  [/^checkpointHash recalculé (0x[0-9a-f]+) différent de checkpoint_hash (\S+)$/, "recomputed checkpointHash $1 differs from checkpoint_hash $2"],
  [/^point sans forme canonique : (.*)$/, "checkpoint without canonical form: $1"],
  [/^point signé par (\S+)$/, "checkpoint signed by $1"],
  [/^signature du point invalide sous (\S+)$/, "invalid checkpoint signature under $1"],
  [/^checkpoint_ts (\S+) hors de la validité de la clé (\S+)$/, "checkpoint_ts $1 outside the validity of key $2"],
  [/^cles\.json inexploitable \(E-8\) : signature du point non vérifiable$/, "cles.json unusable (E-8): checkpoint signature cannot be checked"],
  [/^feuille (\d+) couverte \(tree_size (\d+)\), ts (\S+) <= (\S+)$/, "leaf $1 covered (tree_size $2), ts $3 <= $4"],
  [/^leaf_index (\S+) non couvert par tree_size (\S+)$/, "leaf_index $1 not covered by tree_size $2"],
  [/^ts de l'événement (\S+) postérieur à checkpoint_ts (\S+)$/, "ts of the event $1 later than checkpoint_ts $2"],
  [/^chemin ou événement inexploitable$/, "path or event unusable"],
  [/^arbre de (\d+) feuilles préfixe de l'arbre de (\d+) \((\d+) nœud\(s\)\)$/, "$1-leaf tree is a prefix of the $2-leaf tree ($3 node(s))"],
  [/^first_size (\S+) différent de tree_size (\S+)$/, "first_size $1 differs from tree_size $2"],
  [/^second_size (\S+) différent de count (\S+)$/, "second_size $1 differs from count $2"],
  [/^first_root (\S+) différent de root du point (\S+)$/, "first_root $1 differs from the checkpoint root $2"],
  [/^second_root (\S+) différent de root du manifeste (\S+)$/, "second_root $1 differs from the manifest root $2"],
  [/^la preuve de cohérence \((\S+) nœud\(s\)\) n'est pas acceptée pour \((\d+), (\d+)\)$/, "the consistency proof ($1 node(s)) is not accepted for ($2, $3)"],
  [/^consistency inexploitable$/, "consistency unusable"],
  [/^manifeste inexploitable$/, "manifest unusable"],
  [/^last_hash égal au hash recalculé de l'événement (\d+)$/, "last_hash equal to the recomputed hash of event $1"],
  [/^last_hash (\S+) différent du hash recalculé de l'événement (\d+) \((\S+)\)$/, "last_hash $1 differs from the recomputed hash of event $2 ($3)"],
  [/^événement last_seq hors du dossier \(seq (\d+)\) : last_hash non vérifiable$/, "event last_seq outside the dossier (seq $1): last_hash cannot be checked"],
  [/^hash de l'événement (\d+) incalculable$/, "hash of event $1 cannot be computed"],
];

/** Détail d'une vérification de CT-1 en anglais : traduction segment par segment ; un segment non reconnu reste en français. */
export function traduireDetailCT1(detail) {
  if (detail === null) return null;
  return detail
    .split(" ; ")
    .map((segment) => {
      let prefixe = "";
      let reste = segment;
      for (const [re, rempl] of ROLES_EN) {
        if (re.test(reste)) {
          prefixe = reste.match(re)[0].replace(re, rempl);
          reste = reste.replace(re, "");
          break;
        }
      }
      for (const [re, rempl] of SEGMENTS_EN) if (re.test(reste)) return prefixe + reste.replace(re, rempl);
      return prefixe + reste;
    })
    .join("; ");
}

// ---------------------------------------------------------------------------
// Vérification d'un dossier
// ---------------------------------------------------------------------------

/**
 * Vérifie un dossier v0 et rend le corps du rapport (sans `verifier` ni
 * `inputs`, que la ligne de commande ajoute).
 *
 * Paramètres :
 *   fichiers        : nom -> octets des fichiers du dossier lus dans leur limite
 *                     (dossier.json et les parties présentes dans le répertoire) ;
 *   nonLus          : Map nom -> { taille, limite, debut, sha256? } des
 *                     fichiers du dossier au-delà de leur limite, non lus
 *                     (debut : les limite + 1 premiers octets ; sha256 : SHA-256
 *                     des octets complets, calculé en flux, que la ligne de
 *                     commande donne pour attestation-perimetre.json, dont le
 *                     dépassement n'invalide pas le dossier, EX-4.15) ;
 *   schemas         : registre des schémas ($id -> document) ;
 *   ancres          : fichier d'ancres déjà contrôlé par N-1, ou null ;
 *   entetes         : fichier d'en-têtes déjà contrôlé par N-2, ou null ;
 *   pieces          : null, ou { lire(nom) -> octets | null } (pièces fournies
 *                     à part, nommées par leur sha256 sans 0x, EX-4.6) ;
 *   secondManifeste : second manifeste conforme à son schéma, ou null ;
 *   exiger          : numéros des contrôles exigés (--exiger) ;
 *   langue          : "fr" ou "en".
 *
 * Lève J.DossierInutilisable quand dossier.json est absent ou n'est pas du JSON.
 */
export function verifierDossierComplet({ fichiers, nonLus = new Map(), schemas, ancres = null, entetes = null, pieces = null, secondManifeste = null, exiger = [], langue = "fr" }) {
  const L = (fr, en) => (langue === "en" ? en : fr);
  const lang = (t) => choisir(t, langue);

  // Parties refusées avant l'analyse : au-delà de leur limite, non lues (EX-4.11
  // point 2, EX-4.13). La bibliothèque de CT-1 applique elle-même les limites
  // aux octets lus, la profondeur de 128 (EX-4.16) et les règles des parties
  // inexploitables (CT-1 §11.4, révision 0.5).
  const inexploitables = new Map();
  for (const [f, info] of nonLus) inexploitables.set(f, `fichier de ${info.taille} octets, au-delà de la limite de ${info.limite} octets, non lu`);

  // Contrôles 1, 2, 3, 6, 7 : vérifications de CT-1 ; révision 0.3 : AT-1 à AT-7.
  const empreintes = new Map([...nonLus].filter(([, info]) => typeof info.sha256 === "string").map(([f, info]) => [f, info.sha256]));
  const ct1 = J.verifierDossier(fichiers, { schemas, inexploitables, empreintes });

  // Index exploitable (EX-4.11 point 3, EX-4.12 point 2) : sinon rien n'est lu de l'index, ni des parties.
  const parts = ct1.indexExploitable ? ct1.index.parts : null;
  const partie = (name) => (parts ? parts.find((p) => estObjet(p) && p.name === name) ?? null : null);
  const lues = ct1.parties ?? {};
  const ev = lues.evenement ?? null;
  const voisins = lues.voisins ?? null;
  const chemin = lues.chemin ?? null;
  const manifeste = lues.manifeste ?? null;
  const manifesteSig = lues.manifesteSig ?? null;
  const clesDoc = lues.cles ?? null;
  const approbations = lues.approbations ?? null;
  // Partie points-de-controle.json (révision 0.2, EX-5.7) : les K- ne figurent au
  // rapport que si l'index la déclare présente.
  const pPoints = partie(J.PARTIE_POINTS_DE_CONTROLE.name);
  const pointsPresents = Boolean(pPoints && pPoints.present === true);
  const pointsDoc = pointsPresents ? lues.points ?? null : null;
  const point = pointsDoc && estObjet(pointsDoc.checkpoint) ? pointsDoc.checkpoint : null;
  const ancresPoint = pointsDoc && estObjet(pointsDoc.anchors) ? pointsDoc.anchors : {};

  // Vérifications de CT-1 au format du rapport ; raisons de EX-6.3 et EX-5.9.
  const pApprobations = partie("approbations");
  const sansApprobation = Boolean(pApprobations && pApprobations.present === false && pApprobations.reason_if_absent === J.RAISON_AUCUNE_APPROBATION);
  const checks = new Map();
  for (const c of ct1.controles) {
    if (c.id.startsWith("K-") && !pointsPresents) continue;
    let status;
    let reason = null;
    if (c.ok === false) status = "echoue";
    else if (c.execute) status = "reussi";
    else {
      status = "non_execute";
      if (["A-2", "A-3", "A-4"].includes(c.id) && c.detail === J.RAISON_AUCUNE_APPROBATION && sansApprobation) reason = "partie_absente";
      else if (c.id === "A-4" && /^événement de demande \(request_hash /.test(c.detail ?? "")) reason = "piece_hors_dossier";
      else if (c.id === "K-6" && (c.detail ?? "").includes(J.DETAIL_K6_HORS_DOSSIER)) reason = "piece_hors_dossier";
      else reason = "prerequis_en_echec";
    }
    checks.set(c.id, { id: c.id, controls: CONTROLES_CT1[c.id], status, reason, detailFr: c.detail });
  }
  const kStatut = (id) => checks.get(id)?.status ?? null;
  const k1Reussie = kStatut("K-1") === "reussi";
  const k2Reussie = kStatut("K-2") === "reussi";
  // checkpointHash recalculé par K-2 (EX-9.22, EX-10.16, EX-11.25) : l'empreinte que les ancres du point portent.
  let checkpointHash = null;
  if (k2Reussie && point) {
    try {
      checkpointHash = J.hachagePointDeControle(point);
    } catch {
      checkpointHash = null;
    }
  }

  // E-6 avec les pièces fournies à part (EX-4.6).
  let piecesLues = 0;
  if (pieces && checks.get("E-6").status !== "non_execute") {
    const roles = [];
    if (ev) roles.push({ role: "evenement", e: ev });
    if (voisins && estObjet(voisins.previous)) roles.push({ role: "voisin précédent", e: voisins.previous });
    if (voisins && estObjet(voisins.next)) roles.push({ role: "voisin suivant", e: voisins.next });
    if (approbations && Array.isArray(approbations.events)) approbations.events.slice(0, J.EVENEMENTS_MAX_APPROBATIONS).forEach((e, i) => estObjet(e) && roles.push({ role: `approbation[${i}]`, e }));
    const cache = new Map();
    const fautes = [];
    let verifiees = 0;
    for (const { role, e } of roles) {
      for (const { chemin: ou, ref } of J.referencesEvenement(e)) {
        if (!estObjet(ref) || typeof ref.sha256 !== "string" || !RE_HEX32.test(ref.sha256)) continue;
        const nom = ref.sha256.slice(2);
        if (!cache.has(nom)) {
          const octets = pieces.lire(nom);
          if (octets) piecesLues++;
          cache.set(nom, octets);
        }
        const octets = cache.get(nom);
        if (!octets) continue;
        const r = J.verifierReference({ ...ref, value: undefined }, octets);
        verifiees++;
        if (!r.ok) fautes.push(`${role} : ${ou} : pièce ${nom} : ${r.raison}`);
      }
    }
    const e6 = checks.get("E-6");
    if (fautes.length) {
      e6.detailFr = [...(e6.status === "echoue" && e6.detailFr ? [e6.detailFr] : []), ...fautes].join(" ; ");
      e6.status = "echoue";
    } else if (e6.status === "reussi" && verifiees) e6.detailFr = [e6.detailFr, `${[...cache.values()].filter(Boolean).length} pièce(s) fournie(s) à part vérifiée(s)`].filter(Boolean).join(" ; ");
  }

  // P-5 avec le second manifeste (EX-4.7) : continuité de CT-1 §10.3.
  const p1Reussie = checks.get("P-1").status === "reussi";
  if (secondManifeste && p1Reussie && checks.get("P-5").status !== "non_execute") {
    const p5 = checks.get("P-5");
    const fautes = [];
    let succes = null;
    try {
      if (secondManifeste.org_id !== manifeste.org_id || secondManifeste.journal_id !== manifeste.journal_id) fautes.push("second manifeste d'un autre journal (org_id ou journal_id différents)");
      else if (secondManifeste.period_start === manifeste.period_start) fautes.push("second manifeste ni précédent ni suivant (même period_start)");
      else {
        const precede = secondManifeste.period_start < manifeste.period_start;
        const c = precede ? J.verifierContinuiteManifestes(secondManifeste, manifeste) : J.verifierContinuiteManifestes(manifeste, secondManifeste);
        if (!c.valide) fautes.push(...c.erreurs.map((e) => `second manifeste ${precede ? "précédent" : "suivant"} : ${e}`));
        else succes = `continuité avec le manifeste ${precede ? "précédent" : "suivant"} (periodHash ${J.hachageManifeste(secondManifeste)}) vérifiée`;
      }
    } catch (err) {
      fautes.push(`second manifeste sans forme canonique : ${err.message}`);
    }
    if (fautes.length) {
      p5.detailFr = [...(p5.status === "echoue" && p5.detailFr ? [p5.detailFr] : []), ...fautes].join(" ; ");
      p5.status = "echoue";
    } else if (succes && p5.status === "reussi") p5.detailFr = [p5.detailFr, succes].filter(Boolean).join(" ; ");
  }

  // periodHash recalculé (EX-5.4) : P-1 réussie et forme canonique calculable.
  let periodHash = null;
  if (p1Reussie) {
    try {
      periodHash = J.hachageManifeste(manifeste);
    } catch {
      periodHash = null;
    }
  }
  const manifesteP1 = p1Reussie ? manifeste : null;
  const tsEvenement = ev && typeof ev.ts === "string" ? ev.ts : null;

  // Première partie de E-8 : cles.json conforme, org_id et journal_id de l'événement, key_id et
  // public_key uniques, valid_to ≥ valid_from (pour R-10 et N-3).
  const clesListe = lues.clesExploitables ? clesDoc.keys.map((k) => ({ key_id: k.key_id, public_key: k.public_key })) : null;

  // Parties réservées : état de chacune (index exploitable ou non, présente, absente, trop grande, manquante).
  const etatPartie = (name, file) => {
    if (!parts) return { etat: "index" };
    const p = partie(name);
    if (!p || p.present !== true) return { etat: "absente", raison: p && typeof p.reason_if_absent === "string" ? p.reason_if_absent : null };
    const etat = lues.etats?.[file];
    if (etat === "trop_grande") {
      if (nonLus.has(file)) return { etat: "trop_grande", ...nonLus.get(file) };
      const octets = Buffer.from(fichiers[file]);
      return { etat: "trop_grande", taille: octets.length, limite: limiteFichier(file), debut: octets.subarray(0, limiteFichier(file) + 1) };
    }
    if (etat === "manquante" || !fichiers[file]) return { etat: "manquante" };
    return { etat: "presente", octets: fichiers[file] };
  };
  const raisonAbsence = (raison) => (raison === J.RAISON_HORS_PERIMETRE ? "hors_perimetre_version" : "partie_absente");
  const resumeAbsence = (fichiersAbsents, raisons) => {
    const motifs = [...new Set(raisons.map((r) => r ?? L("sans raison déclarée", "no declared reason")))];
    return L(`${fichiersAbsents.join(", ")} ${fichiersAbsents.length > 1 ? "absents" : "absent"} (${motifs.join(" ; ")})`, `${fichiersAbsents.join(", ")} absent (${motifs.join("; ")})`);
  };

  /** Contrôles 4 et 5 : même traitement des états de la partie. */
  const controleBinaire = (name, file, idPremier, limite, verifier) => {
    const e = etatPartie(name, file);
    if (e.etat === "index") return { status: "non_execute", reason: "prerequis_en_echec", summary: L("index dossier.json inexploitable", "dossier.json index unusable"), checks: [], warnings: [], anchors_used: [], facts: null, proposition: null };
    if (e.etat === "absente") return { status: "non_execute", reason: raisonAbsence(e.raison), summary: resumeAbsence([file], [e.raison]), checks: [], warnings: [], anchors_used: [], facts: null, proposition: null };
    const octets = e.etat === "presente" ? e.octets : e.etat === "trop_grande" ? e.debut : Buffer.alloc(0);
    const r = verifier(octets);
    if (e.etat === "trop_grande") {
      // Au-delà de la limite : la vérification qui porte la partie échoue (EX-4.11, point 2).
      const premier = r.checks.find((c) => c.id === idPremier);
      premier.status = "echoue";
      premier.reason = null;
      premier.admitted = null;
      premier.detail = L(`${file} : fichier de ${e.taille} octets, au-delà de la limite de ${limite} octets ; la partie est inexploitable`, `${file}: file of ${e.taille} bytes, beyond the limit of ${limite} bytes; the part is unusable`);
      r.status = "echoue";
      r.reason = null;
      r.summary = L(`vérification(s) en échec : ${idPremier}`, `failed check(s): ${idPremier}`);
      r.facts = null;
      r.proposition = null;
    } else if (e.etat === "manquante") {
      // Déclarée présente, absente du répertoire ou pas un fichier ordinaire : D-2 seule échoue ; la
      // vérification qui porte la partie et les suivantes ne sont pas exécutées (EX-4.11, point 1).
      for (const c of r.checks) {
        c.status = "non_execute";
        c.reason = "prerequis_en_echec";
        c.admitted = false;
        c.detail = c.id === idPremier ? L(`${file} déclaré présent mais absent du répertoire (D-2)`, `${file} declared present but missing from the directory (D-2)`) : L(`prérequis ${idPremier} non exécutée`, `prerequisite ${idPremier} not run`);
      }
      r.status = "non_execute";
      r.reason = "prerequis_en_echec";
      r.summary = L(`${file} déclaré présent mais absent du répertoire`, `${file} declared present but missing from the directory`);
      r.warnings = [];
      r.anchors_used = [];
      r.facts = null;
      r.proposition = null;
    }
    return r;
  };

  // Contrôle 4 : jeton RFC 3161 (section 9).
  const c4 = controleBinaire("jeton_rfc3161", "jeton-rfc3161.der", "T-1", LIMITES.jeton, (octets) => H.verifierJeton(octets, { periodHash, ancres, tsEvenement, langue }));
  // Contrôle 5 : preuve OpenTimestamps (section 10).
  const c5 = controleBinaire("preuve_ots", "preuve.ots", "O-1", LIMITES.ots, (octets) => O.verifierPreuve(octets, { periodHash, entetes, ancres, langue }));

  // Contrôle 8 : registre et certificat de commit (section 11).
  let c8;
  if (!parts) {
    c8 = { statut: "non_execute", raison: "prerequis_en_echec", resume: L("index dossier.json inexploitable", "dossier.json index unusable"), ancresEmployees: [], verifications: [], n4: null, avertissements: [], faits: null, enonce: null, inscriptionsProuvees: [] };
  } else {
    const parties8 = {};
    for (const [name, file] of [["registre", "registre.json"], ["certificat_commit", "certificat-commit.json"], ["validateurs", "validateurs.json"]]) {
      const e = etatPartie(name, file);
      if (e.etat === "absente") parties8[name] = { present: false, raison: e.raison };
      else if (e.etat === "trop_grande") parties8[name] = { present: true, octets: e.debut, tropGrand: true };
      else if (e.etat === "manquante") parties8[name] = { present: true, octets: null, manquante: true };
      else parties8[name] = { present: true, octets: e.octets };
    }
    const pointDeControle8 = pointsPresents ? { orgId: ev?.org_id ?? null, journalId: ev?.journal_id ?? null, keyId: point?.key_id ?? null, checkpointHash, reference: estObjet(ancresPoint.registry) ? ancresPoint.registry : null } : null;
    c8 = R.verifierControle8({ parties: parties8, manifeste: manifesteP1, periodHash, cles: clesListe, ancres, schemas, langue, pointDeControle: pointDeControle8 });
  }

  // K-7, K-8, K-9 : les ancres du point de contrôle du journal (CT-6 §9.9, §11.9, §10.9).
  // Prérequis communs : partie présente et exploitable, K-1 et K-2 réussies ; une
  // ancre nulle est une partie absente (raison admise).
  const faitsPoint = { timestamp: null, bitcoin: null, registry: null };
  const avertissementsK = [];
  const ancresEmployeesK = { 4: [], 5: [] };
  const detailStatuts = (cs) => cs.map((c) => `${c.id} ${c.status}${c.status === "non_execute" && c.reason ? ` (${c.reason})` : ""}`).join(" ; ");
  const poserK = (id, controls, status, reason, detailFr) => checks.set(id, { id, controls, status, reason, detailFr });
  if (pointsPresents) {
    const prerequis = (id, controls) => {
      if (!pointsDoc || !point || kStatut("K-1") !== "reussi") {
        poserK(id, controls, "non_execute", "prerequis_en_echec", kStatut("K-1") === "echoue" ? "K-1 en échec" : "K-1 non exécutée");
        return false;
      }
      return true;
    };
    const ancreNulle = (id, controls, nom) => {
      if (ancresPoint[nom] === null || ancresPoint[nom] === undefined) {
        poserK(id, controls, "non_execute", "partie_absente", `ancre ${nom} nulle`);
        return true;
      }
      return false;
    };
    const sansK2 = (id, controls) => {
      if (!k2Reussie || !checkpointHash) {
        poserK(id, controls, "non_execute", "prerequis_en_echec", "K-2 n'a pas réussi : checkpointHash non recalculé");
        return true;
      }
      return false;
    };
    // K-7 : jeton RFC 3161 du point (EX-9.22).
    if (prerequis("K-7", [4]) && !ancreNulle("K-7", [4], "rfc3161") && !sansK2("K-7", [4])) {
      const octets = estObjet(ancresPoint.rfc3161) ? decoderBase64Canonique(ancresPoint.rfc3161.token, LIMITES.jeton) : null;
      if (!octets) poserK("K-7", [4], "echoue", null, `jeton du point inexploitable (base64 non canonique, ou plus de ${LIMITES.jeton} octets décodés)`);
      else {
        const r = H.verifierJeton(octets, { periodHash: checkpointHash, ancres, tsEvenement, langue });
        const detail = detailStatuts(r.checks) + (r.status === "reussi" && r.summary ? ` ; ${r.summary}` : "");
        poserK("K-7", [4], r.status, r.status === "non_execute" ? r.reason : null, detail);
        for (const w of r.warnings) avertissementsK.push({ id: w.id, check: "K-7", detail: w.detail });
        if (r.status === "reussi") {
          faitsPoint.timestamp = r.facts;
          ancresEmployeesK[4] = r.anchors_used ?? [];
          if (r.facts.upper_bound && J.msHorodatage(point.checkpoint_ts) > Date.parse(r.facts.upper_bound)) {
            avertissementsK.push({ id: "AV-K-2", check: "K-7", detail: L(`checkpoint_ts ${point.checkpoint_ts} postérieur à genTime + accuracy du jeton du point (${r.facts.upper_bound}) : l'horloge de l'enregistreur avançait sur celle de l'autorité, ou checkpoint_ts est faux`, `checkpoint_ts ${point.checkpoint_ts} later than genTime + accuracy of the checkpoint token (${r.facts.upper_bound}): the recorder clock was ahead of the authority's, or checkpoint_ts is wrong`) });
          }
          // AV-K-4 (CT-6 §7.9, CT-5 §13) : jeton très postérieur au point ; le verdict ne change pas.
          if (r.facts.upper_bound && Date.parse(r.facts.upper_bound) - J.msHorodatage(point.checkpoint_ts) > SEUIL_AV_K4_S * 1000) {
            avertissementsK.push({ id: "AV-K-4", check: "K-7", detail: L(`genTime + accuracy du jeton du point (${r.facts.upper_bound}) postérieur de plus de ${SEUIL_AV_K4_S} s à checkpoint_ts ${point.checkpoint_ts} : la contresignature est tardive, ou le point a été produit après coup`, `genTime + accuracy of the checkpoint token (${r.facts.upper_bound}) more than ${SEUIL_AV_K4_S} s after checkpoint_ts ${point.checkpoint_ts}: the countersignature is late, or the checkpoint was produced after the fact`) });
          }
        }
      }
    }
    // K-9 : preuve OpenTimestamps du point (EX-10.16).
    if (prerequis("K-9", [5]) && !ancreNulle("K-9", [5], "ots") && !sansK2("K-9", [5])) {
      const octets = estObjet(ancresPoint.ots) ? decoderBase64Canonique(ancresPoint.ots.proof, LIMITES.ots) : null;
      if (!octets) poserK("K-9", [5], "echoue", null, `preuve du point inexploitable (base64 non canonique, ou plus de ${LIMITES.ots} octets décodés)`);
      else {
        const r = O.verifierPreuve(octets, { periodHash: checkpointHash, entetes, ancres, langue });
        const detail = detailStatuts(r.checks) + (r.status === "reussi" && r.summary ? ` ; ${r.summary}` : "");
        poserK("K-9", [5], r.status, r.status === "non_execute" ? r.reason : null, detail);
        for (const w of r.warnings) avertissementsK.push({ id: w.id, check: "K-9", detail: w.detail });
        if (r.status === "reussi") {
          faitsPoint.bitcoin = r.facts;
          ancresEmployeesK[5] = r.anchors_used ?? [];
        }
      }
    }
    // K-8 : référence au registre (EX-11.25) ; l'inclusion est l'affaire de R-11.
    if (prerequis("K-8", [8]) && !ancreNulle("K-8", [8], "registry") && !sansK2("K-8", [8])) {
      const ref = estObjet(ancresPoint.registry) ? ancresPoint.registry : {};
      const attendue = R.empreinteAncre(ev.org_id, ev.journal_id, checkpointHash);
      const fautes = [];
      if (ref.fingerprint !== attendue || attendue === J.HASH_NUL) fautes.push(`fingerprint ${ref.fingerprint} au lieu de keccak256(org_id ‖ journal_id ‖ checkpoint_hash) = ${attendue}`);
      if (ref.doc_type !== R.DOC_TYPE_POINT_DE_CONTROLE) fautes.push(`doc_type ${ref.doc_type} au lieu de ${R.DOC_TYPE_POINT_DE_CONTROLE} (noortrace/point-de-controle/v0)`);
      const registryAncre = ancres?.registry ?? null;
      if (registryAncre && ref.contract !== registryAncre.contracts.attestation_registry) fautes.push(`contract ${ref.contract} au lieu de AttestationRegistry ${registryAncre.contracts.attestation_registry} de l'ancre`);
      if (fautes.length) poserK("K-8", [8], "echoue", null, fautes.join(" ; "));
      else if (!registryAncre) poserK("K-8", [8], "non_execute", "ancre_absente", ancres ? "le fichier d'ancres ne donne pas d'ancre registry : contract non comparé" : "aucun fichier d'ancres : contract non comparé");
      else {
        const prouvee = c8.statut === "reussi" && Boolean(c8.entreePoint?.rattachee);
        // AV-K-1 (EX-11.25) : référence déclarative faute d'entrée rattachée pour une raison admise (parties absentes, entrée
        // absente, R-11 non exécutée sous partie_absente ou ancre_absente) ; une R-11 en échec est rapportée comme telle, et une
        // R-11 non exécutée sous prerequis_en_echec (règle 3 d'EX-11.24, révision 0.9, ou R-6, R-7, K-2 non réussies) l'est par
        // blocking_unexecuted : ni l'une ni l'autre ne lève AV-K-1 (comme le binaire Go ; revue de sécurité de l'étape 8).
        const r11Echoue = c8.verifications.some((v) => v.id === "R-11" && v.status === "echoue");
        const r11Bloquee = c8.verifications.some((v) => v.id === "R-11" && v.status === "non_execute" && v.reason === "prerequis_en_echec");
        faitsPoint.registry = {
          chain_id_declared: ref.chain_id,
          contract: ref.contract,
          fingerprint: ref.fingerprint,
          doc_type: ref.doc_type,
          block_number: ref.block_number,
          block_hash: ref.block_hash,
          transaction_hash_declared: ref.transaction_hash,
          log_index: ref.log_index,
          inclusion: prouvee ? "prouvee" : "declarative",
          block_time: prouvee ? c8.entreePoint.block_time : null,
          issuer: prouvee ? c8.entreePoint.issuer : null,
        };
        poserK("K-8", [8], "reussi", null, `fingerprint ${ref.fingerprint} = keccak256(org_id ‖ journal_id ‖ checkpoint_hash), doc_type du point de contrôle, contract égal à AttestationRegistry de l'ancre ; inclusion ${prouvee ? `prouvée par R-11 (bloc ${c8.entreePoint.block_number})` : "déclarative"}`);
        if (!prouvee && !r11Echoue && !r11Bloquee) avertissementsK.push({ id: "AV-K-1", check: "K-8", detail: L(`référence au registre du point de contrôle déclarative (bloc ${ref.block_number}, transaction ${ref.transaction_hash}) : aucune entrée ancre_point_de_controle de registre.json rattachée par R-11, l'inclusion de l'ancre du point n'est pas prouvée`, `declarative registry reference of the checkpoint (block ${ref.block_number}, transaction ${ref.transaction_hash}): no ancre_point_de_controle entry of registre.json tied by R-11, the inclusion of the checkpoint anchor is not proven`) });
      }
    }
    // Les détails de K-7 à K-9 sont déjà dans la langue de sortie : ils ne passent pas par la traduction de CT-1.
    for (const id of ["K-7", "K-8", "K-9"]) if (checks.has(id)) checks.get(id).dejaTraduit = true;
  }

  // N-3 : clés d'enregistreur du fichier d'ancres (EX-12.4).
  const orgId = ev?.org_id ?? null;
  const journalId = ev?.journal_id ?? null;
  const recordersDossier = (ancres?.recorders ?? []).map((r, i) => ({ ...r, indice: i })).filter((r) => r.org_id === orgId && r.journal_id === journalId);
  let n3 = null;
  const clesConfirmeesN3 = new Set();
  const pointeursN3 = [];
  if (ancres && recordersDossier.length) {
    if (!clesListe) {
      n3 = { status: "non_execute", reason: "prerequis_en_echec", detail: T("cles.json inexploitable (première partie de E-8)", "cles.json unusable (first part of E-8)") };
    } else {
      const signataires = new Set();
      const ajouter = (e) => estObjet(e) && typeof e.recorder_key_id === "string" && signataires.add(e.recorder_key_id);
      ajouter(ev);
      if (voisins) [voisins.previous, voisins.next].forEach(ajouter);
      if (approbations && Array.isArray(approbations.events)) approbations.events.slice(0, J.EVENEMENTS_MAX_APPROBATIONS).forEach(ajouter);
      if (manifesteSig && typeof manifesteSig.recorder_key_id === "string") signataires.add(manifesteSig.recorder_key_id);
      if (pointsPresents && k1Reussie && point && typeof point.key_id === "string") signataires.add(point.key_id);
      // Clés employées par le verdict (EX-12.4, révision 0.9) : la clé de l'événement
      // prouvé, celle du manifeste et, quand K-1 a réussi, celle du point de contrôle. Chacune doit être comparée et égale
      // pour que N-3 réussisse ; une clé employée sans ancre dans recorders rend N-3 non exécutée (ancre_absente), et le
      // contrôle 6 avec elle : un dossier entier forgé sous un key_id absent des enregistreurs ne passe plus avec --exiger 6.
      const employees = [];
      const employer = (k) => typeof k === "string" && !employees.includes(k) && employees.push(k);
      employer(ev?.recorder_key_id);
      employer(manifesteSig?.recorder_key_id);
      if (pointsPresents && k1Reussie && point) employer(point.key_id);
      const comparees = [];
      const differences = [];
      for (const cle of clesListe) {
        if (!signataires.has(cle.key_id)) continue;
        const a = recordersDossier.find((r) => r.key_id === cle.key_id);
        if (!a) continue;
        comparees.push({ cle, a });
        if (a.public_key !== cle.public_key) differences.push(T(`${cle.key_id} : public_key ${cle.public_key} de cles.json différente de ${a.public_key} de l'ancre (/recorders/${a.indice})`, `${cle.key_id}: public_key ${cle.public_key} of cles.json differs from ${a.public_key} of the anchors file (/recorders/${a.indice})`));
      }
      const nonComparees = employees.filter((k) => !comparees.some((x) => x.cle.key_id === k));
      if (differences.length) n3 = { status: "echoue", reason: null, detail: T(differences.map((d) => d.fr).join(" ; "), differences.map((d) => d.en).join("; ")) };
      else if (comparees.length && !nonComparees.length) {
        for (const { cle } of comparees) clesConfirmeesN3.add(cle.key_id);
        // anchors_used du contrôle 6 : les seules ancres des clés employées (EX-12.4).
        for (const x of comparees) if (employees.includes(x.cle.key_id)) pointeursN3.push(`/recorders/${x.a.indice}`);
        pointeursN3.sort((x, y) => Number(x.split("/")[2]) - Number(y.split("/")[2]));
        const ids = comparees.map((x) => x.cle.key_id);
        const ptrs = comparees.map((x) => `/recorders/${x.a.indice}`).join(", ");
        n3 = {
          status: "reussi",
          reason: null,
          detail: T(`${joindreListe(ids, "fr")} de cles.json ${ids.length > 1 ? "égales aux clés" : "égale à la clé"} de l'ancre (${ptrs})`, `${joindreListe(ids, "en")} of cles.json equal to the anchors file's ${ids.length > 1 ? "keys" : "key"} (${ptrs})`),
        };
      } else n3 = { status: "non_execute", reason: "ancre_absente", detail: T(`${joindreListe(nonComparees, "fr")}, clé(s) employée(s) par le dossier, sans ancre dans les enregistreurs du fichier d'ancres pour ce journal (EX-12.4)`, `${joindreListe(nonComparees, "en")}, key(s) the dossier uses, without anchor among the anchors file's recorders for this journal (EX-12.4)`) };
    }
  }

  // Liste des vérifications, dans l'ordre de la section 5.2 : D, E, C, M, P, A, K (partie présente), AT (partie présente, révision 0.3), T, O, R, N.
  const liste = [];
  for (const c of J.CONTROLES_DOSSIER) {
    const x = checks.get(c.id);
    if (!x) continue;
    const detail = x.detailFr === null || x.detailFr === undefined ? null : langue === "en" && !x.dejaTraduit ? traduireDetailCT1(x.detailFr) : x.detailFr;
    liste.push({ id: x.id, controls: x.controls, status: x.status, reason: x.reason, admitted: x.status === "non_execute" ? x.reason !== "prerequis_en_echec" : null, detail: nonVide(detail) });
  }
  // AT-1 à AT-7 (EX-5.10) : seulement quand l'index déclare la partie présente ; sans effet sur les statuts (EX-5.11).
  const attestation = ct1.attestation;
  if (attestation) for (const c of attestation.checks) liste.push({ id: c.id, controls: c.controls, status: c.status, reason: c.reason, admitted: c.admitted, detail: nonVide(lang(c.detail)) });
  const estAT = (id) => id.startsWith("AT-");
  const normaliser = (c) => ({ id: c.id, controls: c.controls, status: c.status, reason: c.status === "non_execute" ? c.reason : null, admitted: c.status === "non_execute" ? c.reason !== "prerequis_en_echec" : null, detail: nonVide(c.detail) });
  for (const c of c4.checks) liste.push(normaliser(c));
  for (const c of c5.checks) liste.push(normaliser(c));
  for (const c of c8.verifications) liste.push(normaliser(c));
  if (n3) liste.push(normaliser({ id: "N-3", controls: [6], status: n3.status, reason: n3.reason, detail: lang(n3.detail) }));
  if (c8.n4) liste.push(normaliser(c8.n4));
  const parId = new Map(liste.map((c) => [c.id, c]));

  // Statut des contrôles 1, 2, 3, 6, 7 (EX-6.4, EX-6.5).
  const statutCT1 = (ids, sansEffet = []) => {
    const vs = ids.map((id) => parId.get(id)).filter(Boolean);
    if (vs.some((v) => v.status === "echoue")) return { status: "echoue", reason: null };
    const non = vs.filter((v) => v.status === "non_execute" && v.reason !== "piece_hors_dossier" && !sansEffet.includes(v.id));
    if (non.length) return { status: "non_execute", reason: ORDRE_RAISONS.find((r) => non.some((v) => v.reason === r)) ?? "prerequis_en_echec" };
    return { status: "reussi", reason: null };
  };
  // Vérifications K- rattachées à chaque contrôle, dans l'ordre du rapport (EX-5.7) ; absentes sans la partie.
  const kDe = (n) => (pointsPresents ? VERIFICATIONS_K[n] ?? [] : []);
  const idsControle = {
    1: VERIFICATIONS_CT1[1],
    2: [...VERIFICATIONS_CT1[2], ...kDe(2)],
    3: [...VERIFICATIONS_CT1[3], ...kDe(3)],
    4: [...kDe(4), ...c4.checks.map((c) => c.id)],
    5: [...kDe(5), ...c5.checks.map((c) => c.id)],
    6: [...VERIFICATIONS_CT1[6], ...kDe(6), ...(n3 ? ["N-3"] : [])],
    7: VERIFICATIONS_CT1[7],
    8: [...kDe(8), ...c8.verifications.map((c) => c.id), ...(c8.n4 ? ["N-4"] : [])],
  };
  // Une K- en échec fait échouer son contrôle ; non exécutée, elle est sans effet (EX-5.8, EX-9.18, EX-10.12, EX-11.20).
  const kEchoue = (id) => kStatut(id) === "echoue";
  const avecEchecK = (base, id, echecsBase) => {
    if (!kEchoue(id)) return base;
    const ids = [...echecsBase, id];
    return { ...base, status: "echoue", reason: null, summary: L(`vérification(s) en échec : ${ids.join(", ")}`, `failed check(s): ${ids.join(", ")}`) };
  };
  const c4Final = avecEchecK({ status: c4.status, reason: c4.reason, summary: c4.summary ?? null }, "K-7", c4.checks.filter((c) => c.status === "echoue").map((c) => c.id));
  const c5Final = avecEchecK({ status: c5.status, reason: c5.reason, summary: c5.summary ?? null }, "K-9", c5.checks.filter((c) => c.status === "echoue").map((c) => c.id));
  const c8Final = avecEchecK({ status: c8.statut, reason: c8.raison, summary: c8.resume ?? null }, "K-8", [...c8.verifications.filter((c) => c.status === "echoue").map((c) => c.id), ...(c8.n4?.status === "echoue" ? ["N-4"] : [])]);
  const statuts = {
    1: statutCT1(idsControle[1]),
    2: statutCT1(idsControle[2], kDe(2)),
    3: statutCT1(idsControle[3], kDe(3)),
    4: { status: c4Final.status, reason: c4Final.reason },
    5: { status: c5Final.status, reason: c5Final.reason },
    // EX-12.4 (révision 0.9) : N-3 non exécutée faute d'une clé employée dans recorders rend le contrôle 6 non_execute (ancre_absente).
    6: statutCT1(idsControle[6], kDe(6)),
    7: statutCT1(idsControle[7]),
    8: { status: c8Final.status, reason: c8Final.reason },
  };
  // Les AT- figurent dans la liste checks des contrôles 7 (AT-1 à AT-5) et 6 (AT-6, AT-7), après leurs vérifications ; elles n'entrent ni dans le statut ni dans le résumé (EX-5.10, EX-5.11).
  const atDe = (n) => (attestation ? attestation.checks.filter((c) => c.controls.includes(n)).map((c) => c.id) : []);
  const reussi = (n) => statuts[n].status === "reussi";

  // Pièces d'essai (CT-6 EX-6.23, EX-6.24, complément du 2026-11-19) : clés d'enregistreur (AV-N-1) et approbateurs (AV-N-2).
  const avertissementsEssai = [];
  // Pièces d'essai que l'énoncé marque (EX-6.8, complément du 2026-11-23) : celles qui lèvent un avertissement ci-dessous.
  const piecesEssai = { cles: new Set(), approbateurs: new Set(), autorites: new Set(), registres: new Set() };
  {
    const clePublique = (k) => clesListe?.find((x) => x.key_id === k)?.public_key ?? null;
    const dites = new Set();
    const cleEssai = (k, role, check) => {
      if (typeof k !== "string" || dites.has(k)) return;
      dites.add(k);
      if (estCleEnregistreurEssai(clePublique(k))) {
        avertissementsEssai.push({ id: "AV-N-1", check, detail: detailsEssai.cle(k, role) });
        piecesEssai.cles.add(k);
      }
    };
    if (reussi(6)) {
      cleEssai(ev?.recorder_key_id, "evenement", "E-8");
      cleEssai(manifesteSig?.recorder_key_id, "manifeste", "P-5");
    }
    if (point && kStatut("K-3") === "reussi") {
      if (!reussi(6)) dites.add(ev?.recorder_key_id).add(manifesteSig?.recorder_key_id);
      cleEssai(point.key_id, "point", "K-3");
    }
    if (reussi(7)) {
      for (const a of ev.approval.approvers) {
        if (!estApprobateurEssai(a)) continue;
        avertissementsEssai.push({ id: "AV-N-2", check: "E-9", detail: detailsEssai.approbateur(a) });
        piecesEssai.approbateurs.add(minuscule(a));
      }
    }
    // Autorité d'horodatage d'essai (AV-T-5) : celle que T-7 a retenue, premier pointeur des ancres employées, pour le
    // contrôle 4 réussi (vérification T-7) et pour K-7 réussie (jeton du point).
    const autoriteEssai = (pointeur, check) => {
      const m = /^\/tsa_authorities\/([0-9]+)$/.exec(pointeur ?? "");
      const a = m ? ancres?.tsa_authorities?.[Number(m[1])] : undefined;
      if (!a) return;
      const sha = "0x" + crypto.createHash("sha256").update(Buffer.from(a.certificate.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64")).digest("hex");
      if (estCertificatEssai(sha)) {
        avertissementsEssai.push({ id: "AV-T-5", check, detail: detailsEssai.autorite(a.name, sha) });
        piecesEssai.autorites.add(a.name);
      }
    };
    if (reussi(4)) autoriteEssai(c4.anchors_used?.[0], "T-7");
    if (kStatut("K-7") === "reussi") autoriteEssai(ancresEmployeesK[4]?.[0], "K-7");
    // Registre d'essai (AV-R-4) : contrôle 8 réussi sur le réseau de développement.
    if (reussi(8) && estChaineEssai(ancres?.registry?.chain_id)) {
      avertissementsEssai.push({ id: "AV-R-4", check: "R-4", detail: detailsEssai.registre(ancres.registry.chain_id) });
      piecesEssai.registres.add(ancres.registry.chain_id);
    }
    // Clé de chaîne d'essai (AV-N-1 sur N-4) : N-4 réussie ; l'enregistreur de l'ancre est la dernière ancre employée du contrôle 8.
    if (c8?.n4?.status === "reussi") {
      const m = /^\/recorders\/([0-9]+)$/.exec((c8.ancresEmployees ?? []).at(-1) ?? "");
      const rec = m ? ancres?.recorders?.[Number(m[1])] : undefined;
      if (rec && estCleChaineEssai(rec.chain_key)) avertissementsEssai.push({ id: "AV-N-1", check: "N-4", detail: detailsEssai.cleChaine(rec.chain_key, rec.key_id) });
    }
  }

  // Provenance des clés employées (EX-3.6, EX-6.8) : clé par clé, ancres
  // (confirmée par N-3), registre (inscription prouvée par R-10 dans un
  // contrôle 8 réussi) ou dossier ; « mixte » quand les deux clés diffèrent.
  const cleEvenement = ev?.recorder_key_id ?? null;
  const cleManifeste = manifesteSig?.recorder_key_id ?? null;
  const inscrites = new Set(reussi(8) ? (c8.inscriptionsProuvees ?? []).map((x) => x.key_id) : []);
  const provenanceCle = (k) => (clesConfirmeesN3.has(k) ? "ancres" : inscrites.has(k) ? "registre" : "dossier");
  const provenanceEvenement = provenanceCle(cleEvenement);
  const provenanceManifeste = provenanceCle(cleManifeste);
  const provenance = provenanceEvenement === provenanceManifeste ? provenanceEvenement : "mixte";

  // Résumés des contrôles.
  const echecsDe = (n) => idsControle[n].filter((id) => parId.get(id)?.status === "echoue");
  const bloquantsDe = (n) => idsControle[n].filter((id) => parId.get(id)?.status === "non_execute" && parId.get(id).reason === "prerequis_en_echec");
  const resumeGenerique = (n) => {
    const s = statuts[n];
    if (s.status === "echoue") return L(`vérification(s) en échec : ${echecsDe(n).join(", ")}`, `failed check(s): ${echecsDe(n).join(", ")}`);
    if (s.status === "non_execute" && s.reason === "prerequis_en_echec") return L(`vérification(s) non exécutée(s) sans raison admise : ${bloquantsDe(n).join(", ")}`, `check(s) not run without an admitted reason: ${bloquantsDe(n).join(", ")}`);
    return null;
  };
  const voisinsSeq = { p: estObjet(voisins?.previous) ? voisins.previous.seq : null, n: estObjet(voisins?.next) ? voisins.next.seq : null };
  const provTexte = {
    ancres: { pl: T("clés fournies par le fichier d'ancres", "keys given by the anchors file"), sg: T("clé fournie par le fichier d'ancres", "key given by the anchors file"), seule: T("fournie par le fichier d'ancres", "given by the anchors file") },
    registre: { pl: T("clés inscrites au registre", "keys registered in the registry"), sg: T("clé inscrite au registre", "key registered in the registry"), seule: T("inscrite au registre", "registered in the registry") },
    dossier: { pl: T("clés déclarées par le dossier", "keys declared by the dossier"), sg: T("clé déclarée par le dossier", "key declared by the dossier"), seule: T("déclarée par le dossier", "declared by the dossier") },
  };
  const resumes = {};
  resumes[1] = reussi(1) ? L("hachage canonique recalculé égal à hash", "recomputed canonical hash equals hash") : resumeGenerique(1);
  if (reussi(2)) {
    const { p, n } = voisinsSeq;
    resumes[2] =
      p !== null && n !== null ? L(`chaîné aux voisins seq ${p} et ${n}`, `chained to neighbours seq ${p} and ${n}`)
      : p !== null ? L(`chaîné au voisin précédent seq ${p} (le dossier ne fournit pas de suivant)`, `chained to previous neighbour seq ${p} (the dossier gives no next event)`)
      : n !== null ? L(`premier événement du journal, chaîné au voisin suivant seq ${n}`, `first event of the journal, chained to next neighbour seq ${n}`)
      : L("premier événement du journal, sans voisin dans le dossier", "first event of the journal, with no neighbour in the dossier");
  } else resumes[2] = resumeGenerique(2);
  resumes[3] = reussi(3) ? L(`feuille ${chemin.leaf_index} de l'arbre de ${chemin.tree_size} du manifeste ${periodHash}`, `leaf ${chemin.leaf_index} of the ${chemin.tree_size}-leaf tree of manifest ${periodHash}`) : resumeGenerique(3);
  resumes[4] = c4Final.summary;
  resumes[5] = c5Final.summary;
  if (reussi(6)) {
    const deux = cleEvenement !== cleManifeste;
    if (provenance === "mixte") {
      const pe = provTexte[provenanceEvenement].seule;
      const pm = provTexte[provenanceManifeste].seule;
      resumes[6] = L(`${cleEvenement} (événement, ${pe.fr}), ${cleManifeste} (manifeste, ${pm.fr})`, `${cleEvenement} (event, ${pe.en}), ${cleManifeste} (manifest, ${pm.en})`);
    } else {
      const prov = provTexte[provenance][deux ? "pl" : "sg"];
      resumes[6] = deux ? L(`${cleEvenement} (événement), ${cleManifeste} (manifeste), ${prov.fr}`, `${cleEvenement} (event), ${cleManifeste} (manifest), ${prov.en}`) : L(`${cleEvenement} (événement et manifeste), ${prov.fr}`, `${cleEvenement} (event and manifest), ${prov.en}`);
    }
  } else resumes[6] = resumeGenerique(6);
  if (reussi(7)) {
    const a = ev.approval;
    const n = a.approvers.length;
    const horsDossier = parId.get("A-4")?.reason === "piece_hors_dossier";
    // La décision est nommée quand ce n'est pas une approbation (F3, EX-6.8).
    const quoi = { approuve: T("", ""), refuse: T(" (refus)", " (refusal)"), expire: T(" (demande expirée)", " (expired request)") }[a.decision] ?? T(` (${a.decision})`, ` (${a.decision})`);
    const sig = n === 0 ? T("aucune signature", "no signature") : T(`${n} signature${n > 1 ? "s" : ""}`, `${n} signature${n > 1 ? "s" : ""}`);
    resumes[7] = L(`${a.ticket}${quoi.fr} : ${sig.fr}, seuil ${a.threshold.required} sur ${a.threshold.size}${horsDossier ? " ; A-4 hors dossier" : ""}`, `${a.ticket}${quoi.en}: ${sig.en}, threshold ${a.threshold.required} of ${a.threshold.size}${horsDossier ? "; A-4 outside the dossier" : ""}`);
  } else if (statuts[7].status === "non_execute" && statuts[7].reason === "partie_absente") {
    resumes[7] = resumeAbsence(["approbations.json"], [pApprobations?.reason_if_absent ?? null]);
  } else resumes[7] = resumeGenerique(7);
  resumes[8] = c8Final.summary;

  const fusionner = (a, b) => [...new Set([...a, ...b])];
  const anchorsUsed = { 1: [], 2: [], 3: [], 4: fusionner(c4.anchors_used ?? [], ancresEmployeesK[4]), 5: fusionner(c5.anchors_used ?? [], ancresEmployeesK[5]), 6: n3 && n3.status !== "non_execute" ? pointeursN3 : [], 7: [], 8: c8.ancresEmployees ?? [] };
  const controls = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => ({
    number: n,
    status: statuts[n].status,
    reason: statuts[n].status === "non_execute" ? statuts[n].reason : null,
    checks: [...idsControle[n], ...atDe(n)],
    anchors_used: anchorsUsed[n],
    summary: nonVide(resumes[n]),
  }));

  // Verdict (EX-6.7) ; les AT- n'y entrent pas (EX-5.11).
  const failed_checks = liste.filter((c) => c.status === "echoue" && !estAT(c.id)).map((c) => c.id);
  const blocking_unexecuted = liste.filter((c) => c.status === "non_execute" && c.reason === "prerequis_en_echec" && !estAT(c.id)).map((c) => c.id);
  // Avertissements (EX-6.15), avec ceux de pièce d'essai (EX-6.24).
  const warnings = ordonnerAvertissements(
    [...avertissementsK, ...(attestation ? attestation.avertissements : []), ...c4.warnings, ...c5.warnings, ...c8.avertissements, ...avertissementsEssai],
    liste,
  ).map((w) => ({ id: w.id, check: w.check ?? null, detail: lang(w.detail) }));
  // Contrôles réussis sans valeur de preuve (EX-6.25), d'après ce que le rapport portera.
  const sansValeur = controlesSansValeur({
    controls: [1, 2, 3, 4, 5, 6, 7, 8].map((n) => ({ number: n, status: statuts[n].status })),
    warnings,
    facts: { approval: reussi(7) ? { approvers: ev.approval.approvers, required: ev.approval.threshold.required } : null },
  });
  const requis = [...new Set(exiger)].sort((a, b) => a - b);
  const nonReussisExiges = requis.filter((n) => !reussi(n));
  const sansValeurExiges = requis.filter((n) => sansValeur.includes(n));
  // Complément du 2026-11-23 (EX-6.26) : une seule pièce d'essai, quelle que soit sa vérification (K-3, K-7, K-9
  // compris) et quel que soit le seuil, suffit : le verdict n'est jamais `valide`.
  const pieceEssai = warnings.some((w) => estAvertissementEssai(w.id));
  const exigenceNonRemplie = nonReussisExiges.length > 0 || sansValeurExiges.length > 0;
  // Complément du 2026-12-27 (EX-6.26 ; audit du 2026-12-01, constats V-1 et V-2) : le verdict n'est `valide` que
  // si le réviseur a fourni lui-même de quoi le fonder. Un contrôle non exécuté faute d'ancre (date, ancrage,
  // registre, signature de l'enregistreur), ou une clé d'enregistreur prise dans le dossier, laissent la preuve
  // reposer sur ce que le dossier dit de lui-même : un dossier fabriqué de toutes pièces passerait.
  const nonAncree = confianceNonAncree({
    controls: [1, 2, 3, 4, 5, 6, 7, 8].map((n) => ({ number: n, status: statuts[n].status, reason: statuts[n].status === "non_execute" ? statuts[n].reason : null })),
    facts: { recorder_keys: reussi(6) ? { event_key_source: provenanceEvenement, manifest_key_source: provenanceManifeste } : null },
  }).vrai;
  const verdict = failed_checks.length || blocking_unexecuted.length ? "invalide" : exigenceNonRemplie || pieceEssai || nonAncree ? "incomplet" : "valide";
  const exit_code = { valide: 0, invalide: 1, incomplet: 3 }[verdict];
  // Pourquoi le verdict est `incomplet` (EX-8.12) : dans l'ordre de RAISONS_INCOMPLET ; vide sinon.
  const incomplete_reasons = verdict === "incomplet" ? RAISONS_INCOMPLET.filter((r) => ({ exigence_non_remplie: exigenceNonRemplie, piece_essai: pieceEssai, confiance_non_ancree: nonAncree })[r]) : [];

  // Désignation de l'événement et de la période (EX-6.13) : valeurs bien formées seulement.
  const event = ev && Number.isSafeInteger(ev.seq) && ev.seq >= 0 && typeof ev.hash === "string" && RE_HEX32.test(ev.hash) && typeof ev.ts === "string" && RE_HORODATAGE.test(ev.ts) ? { seq: ev.seq, hash: ev.hash, ts: ev.ts, tool: typeof ev.execution?.tool === "string" ? ev.execution.tool : null } : null;
  const org_id = ev && typeof ev.org_id === "string" && RE_HEX32.test(ev.org_id) ? ev.org_id : null;
  const journal_id = ev && typeof ev.journal_id === "string" && RE_HEX32.test(ev.journal_id) ? ev.journal_id : null;
  const period = periodHash ? { period_start: manifeste.period_start, period_end: manifeste.period_end, period_hash: periodHash } : null;

  // Faits (EX-6.13) : valeurs des contrôles réussis seulement.
  // facts.checkpoint (EX-6.17) : contrôles 1, 3 et 6 réussis, K-1 à K-5 réussies, K-6 réussie ou pièce hors dossier.
  const k6Admise = kStatut("K-6") === "reussi" || (kStatut("K-6") === "non_execute" && checks.get("K-6")?.reason === "piece_hors_dossier");
  const pointEtabli = pointsPresents && point && reussi(1) && reussi(3) && reussi(6) && ["K-1", "K-2", "K-3", "K-4", "K-5"].every((id) => kStatut(id) === "reussi") && k6Admise;
  const clePoint = point && typeof point.key_id === "string" ? point.key_id : null;
  const provenancePoint = clePoint ? provenanceCle(clePoint) : "dossier";
  let checkpointFacts = null;
  if (pointEtabli) {
    const upper = faitsPoint.timestamp?.upper_bound ?? null;
    const fenetre = upper ? Date.parse(upper) - J.msHorodatage(ev.ts) : null;
    checkpointFacts = {
      tree_size: point.tree_size,
      last_seq: point.last_seq,
      leaf_index: chemin.leaf_index,
      checkpoint_ts: point.checkpoint_ts,
      checkpoint_hash: checkpointHash,
      key_id: clePoint,
      key_source: provenancePoint,
      consistency: { first_size: pointsDoc.consistency.first_size, second_size: pointsDoc.consistency.second_size, path_length: pointsDoc.consistency.path.length },
      last_hash_checked: kStatut("K-6") === "reussi",
      timestamp: faitsPoint.timestamp,
      bitcoin: faitsPoint.bitcoin,
      registry: faitsPoint.registry,
      rewrite_window_end: upper,
      rewrite_window_ms: Number.isFinite(fenetre) ? fenetre : null,
    };
  }
  const facts = {
    recorder_keys: reussi(6) ? { event_key_id: cleEvenement, manifest_key_id: cleManifeste, source: provenance, event_key_source: provenanceEvenement, manifest_key_source: provenanceManifeste } : null,
    approval: reussi(7) ? { decision: ev.approval.decision, ticket: ev.approval.ticket, approvers: [...ev.approval.approvers], required: ev.approval.threshold.required, size: ev.approval.threshold.size, set_source: "dossier" } : null,
    timestamp: reussi(4) ? c4.facts : null,
    bitcoin: reussi(5) ? c5.facts : null,
    registry: reussi(8) ? c8.faits : null,
    checkpoint: checkpointFacts,
    // facts.perimeter (EX-6.20) : toujours écrit ; l'attestation retenue, déclarée, ou null.
    perimeter: attestation && attestation.retenue ? attestation.faits : null,
  };
  // Fragment FK de l'énoncé (EX-6.16) : point établi et au moins une ancre réussie (K-7, K-9, ou K-8 avec inclusion prouvée).
  const inclusionProuvee = faitsPoint.registry?.inclusion === "prouvee";
  const fk = pointEtabli && (kStatut("K-7") === "reussi" || kStatut("K-9") === "reussi" || (kStatut("K-8") === "reussi" && inclusionProuvee))
    ? {
        tree_size: point.tree_size,
        checkpoint_hash: checkpointHash,
        key_id: clePoint,
        provenance_point: provenancePoint,
        jeton: kStatut("K-7") === "reussi" ? faitsPoint.timestamp : null,
        bitcoin: kStatut("K-9") === "reussi" ? faitsPoint.bitcoin : null,
        registre: kStatut("K-8") === "reussi" && inclusionProuvee ? { chain_id: ancres.registry.chain_id, block_number: faitsPoint.registry.block_number, block_time: faitsPoint.registry.block_time, contract: ancres.registry.contracts.attestation_registry } : null,
      }
    : null;

  // Énoncé (EX-6.8, EX-6.9) et borne (EX-6.12).
  let statement;
  if (verdict === "invalide") {
    const fr = [];
    const en = [];
    if (failed_checks.length) {
      fr.push(`Dossier invalide : vérification(s) en échec : ${failed_checks.join(", ")}`);
      en.push(`Invalid dossier: failed check(s): ${failed_checks.join(", ")}`);
      if (blocking_unexecuted.length) {
        fr.push(` ; vérification(s) non exécutée(s) sans raison admise : ${blocking_unexecuted.join(", ")}`);
        en.push(`; check(s) not run without an admitted reason: ${blocking_unexecuted.join(", ")}`);
      }
    } else {
      fr.push(`Dossier invalide : vérification(s) non exécutée(s) sans raison admise : ${blocking_unexecuted.join(", ")}`);
      en.push(`Invalid dossier: check(s) not run without an admitted reason: ${blocking_unexecuted.join(", ")}`);
    }
    fr.push(" ; le vérificateur n'affirme rien sur cet événement.");
    en.push("; the verifier asserts nothing about this event.");
    statement = { fr: fr.join(""), en: en.join("") };
  } else {
    statement = construireEnonce({
      ev,
      voisinsSeq,
      manifeste,
      periodHash,
      cleEvenement,
      cleManifeste,
      provenance,
      provenanceEvenement,
      provenanceManifeste,
      approbation: reussi(7) ? ev.approval : null,
      propositions: { 4: reussi(4) ? c4.proposition : null, 5: reussi(5) ? c5.proposition : null, 8: reussi(8) ? c8.enonce : null },
      statuts,
      pointDeControle: fk,
      perimetre: attestation,
      essai: piecesEssai,
    });
  }
  const nonExecutes = controls.filter((c) => c.status === "non_execute");
  const bound = nonExecutes.length ? L(`verdict borné : ${nonExecutes.map((c) => `contrôle ${c.number} non exécuté (${c.reason})`).join(", ")}`, `bounded verdict: ${nonExecutes.map((c) => `control ${c.number} not run (${c.reason})`).join(", ")}`) : null;

  return {
    event,
    org_id,
    journal_id,
    period,
    controls,
    checks: liste,
    failed_checks,
    blocking_unexecuted,
    absent_parts: ct1.partiesAbsentes.map((p) => ({ name: p.name, file: p.file, reason: p.reason })),
    warnings,
    facts,
    verdict,
    exit_code,
    incomplete_reasons,
    statement,
    bound,
    required_not_passed: verdict === "incomplet" ? nonReussisExiges : [],
    pieces_lues: piecesLues,
  };
}

/**
 * Ordre des avertissements (EX-6.15) : position, dans le rapport, de la
 * vérification qui les lève ; puis identifiant (famille T, O, R, N, puis
 * numéro) ; puis ordre d'émission, qui suit l'ordre de leur objet.
 */
export function ordonnerAvertissements(avertissements, liste) {
  const position = new Map(liste.map((c, i) => [c.id, i]));
  const familles = ["T", "O", "R", "N", "K", "AT"];
  const cle = (w) => {
    const m = /^AV-([A-Z]+)-([0-9]+)$/.exec(w.id) ?? [null, "Z", "0"];
    return [position.get(w.check) ?? liste.length, familles.indexOf(m[1]) === -1 ? familles.length : familles.indexOf(m[1]), Number(m[2])];
  };
  return avertissements
    .map((w, i) => ({ w, i, k: cle(w) }))
    .sort((a, b) => a.k[0] - b.k[0] || a.k[1] - b.k[1] || a.k[2] - b.k[2] || a.i - b.i)
    .map((x) => x.w);
}

/**
 * Énoncé d'un verdict valide ou incomplet (EX-6.8), dans les deux langues :
 * fragments F0 à F6, FK (révision 0.2, EX-6.16), F7 et F8 assemblés sans autre
 * caractère. `pointDeControle` : null, ou { tree_size, checkpoint_hash, key_id,
 * provenance_point, jeton (faits d'EX-9.19 ou null), bitcoin (faits d'EX-10.14
 * ou null), registre ({ chain_id, block_number, block_time, contract } ou null) }.
 */
export function construireEnonce({ ev, voisinsSeq, manifeste, periodHash, cleEvenement, cleManifeste, provenance, provenanceEvenement = provenance, provenanceManifeste = provenance, approbation, propositions, statuts, pointDeControle = null, perimetre = null, essai = null }) {
  const { p, n } = voisinsSeq;
  // Complément du 2026-11-23 (EX-6.8) : chaque pièce d'essai que l'énoncé nomme (clé d'enregistreur, approbateur,
  // autorité d'horodatage, registre) est suivie de la mention, si et seulement si elle lève un avertissement d'EX-6.24.
  const M = MENTION_ESSAI;
  const cle = (id, langue) => (essai?.cles.has(id) ? id + M[langue] : id);
  const adr = (a, langue) => (essai?.approbateurs.has(minuscule(a)) ? a + M[langue] : a);
  const autorite = (nom, langue) => (essai?.autorites.has(nom) ? nom + M[langue] : nom);
  const registre = (id, langue) => (essai?.registres.has(id) ? id + M[langue] : id);
  /** La proposition d'EX-9.20 (F4) ou d'EX-11.22 (F6), avec la mention après l'autorité, le registre et les clés qu'elle nomme. */
  const marquerProposition = (texte, langue) => {
    let t = texte;
    if (!essai) return t;
    const [selon, unite] = langue === "fr" ? ["selon ", " (unité "] : ["according to ", " (unit "];
    for (const nom of essai.autorites) if (t.startsWith(`${selon}${nom}${unite}`)) t = `${selon}${nom}${M[langue]}${t.slice(selon.length + nom.length)}`;
    const sur = langue === "fr" ? "sur le registre " : "on registry ";
    for (const id of essai.registres) if (t.startsWith(`${sur}${id}, `)) t = `${sur}${id}${M[langue]}${t.slice(sur.length + id.length)}`;
    for (const id of essai.cles) {
      for (const avant of langue === "fr" ? ["pour la clé d'enregistreur ", "la clé de chaîne de "] : ["for recorder key ", "the chain key of "]) t = t.split(`${avant}${id}`).join(`${avant}${id}${M[langue]}`);
    }
    return t;
  };
  const voisinage =
    p !== null && n !== null ? T(`chaîné à ses voisins seq ${p} et ${n}`, `chained to its neighbours seq ${p} and ${n}`)
    : p !== null ? T(`chaîné à son voisin précédent seq ${p} (le dossier ne fournit pas de suivant)`, `chained to its previous neighbour seq ${p} (the dossier gives no next event)`)
    : n !== null ? T(`premier événement du journal, chaîné à son voisin suivant seq ${n}`, `the first event of the journal, chained to its next neighbour seq ${n}`)
    : T("premier événement du journal, sans voisin dans le dossier", "the first event of the journal, with no neighbour in the dossier");
  const debut = instantUnix(manifeste.period_start);
  const fin = instantUnix(manifeste.period_end);
  const fr = [];
  const en = [];
  // F0, F1
  fr.push(`L'événement seq ${ev.seq} (hachage ${ev.hash}) du journal ${ev.journal_id} de l'organisation ${ev.org_id}`);
  en.push(`Event seq ${ev.seq} (hash ${ev.hash}) of journal ${ev.journal_id} of organisation ${ev.org_id}`);
  fr.push(` est bien formé, ${voisinage.fr} et inclus dans la période du ${debut} au ${fin} close par le manifeste ${periodHash}`);
  en.push(` is well-formed, ${voisinage.en} and included in the period from ${debut} to ${fin} closed by manifest ${periodHash}`);
  // F2 : provenance commune (pluriel ou singulier), ou clé par clé (cas mixte).
  const PROV = {
    dossier: { fr: ["clés déclarées par le dossier", "clé déclarée par le dossier", "déclarée par le dossier"], en: ["keys declared by the dossier", "declared by the dossier", "declared by the dossier"] },
    registre: { fr: ["clés inscrites au registre", "clé inscrite au registre", "inscrite au registre"], en: ["keys registered in the registry", "registered in the registry", "registered in the registry"] },
    ancres: { fr: ["clés fournies par le fichier d'ancres", "clé fournie par le fichier d'ancres", "fournie par le fichier d'ancres"], en: ["keys given by the anchors file", "given by the anchors file", "given by the anchors file"] },
  };
  const provenanceTexte =
    provenance === "mixte"
      ? {
          fr: `clé ${cle(cleEvenement, "fr")} ${PROV[provenanceEvenement].fr[2]}, clé ${cle(cleManifeste, "fr")} ${PROV[provenanceManifeste].fr[2]}`,
          en: `key ${cle(cleEvenement, "en")} ${PROV[provenanceEvenement].en[2]}, key ${cle(cleManifeste, "en")} ${PROV[provenanceManifeste].en[2]}`,
        }
      : { fr: PROV[provenance].fr[cleEvenement !== cleManifeste ? 0 : 1], en: PROV[provenance].en[cleEvenement !== cleManifeste ? 0 : 1] };
  if (cleEvenement !== cleManifeste) {
    fr.push(` ; l'événement est signé par la clé d'enregistreur ${cle(cleEvenement, "fr")} et le manifeste par la clé ${cle(cleManifeste, "fr")}, ${provenanceTexte.fr}`);
    en.push(`; the event is signed by recorder key ${cle(cleEvenement, "en")} and the manifest by key ${cle(cleManifeste, "en")}, ${provenanceTexte.en}`);
  } else {
    fr.push(` ; l'événement est signé, comme le manifeste, par la clé d'enregistreur ${cle(cleEvenement, "fr")}, ${provenanceTexte.fr}`);
    en.push(`; the event is signed, like the manifest, by recorder key ${cle(cleEvenement, "en")}, ${provenanceTexte.en}`);
  }
  // F3 : selon approval.decision (approuve, refuse, expire). Les approbateurs
  // signent la demande (request_hash, ticket : CT-1 §6.3), non l'appel prouvé :
  // une approbation ou un refus est dit de la demande qu'il nomme (EX-6.8, §7.2).
  if (approbation) {
    const k = approbation.approvers.length;
    const sig = k === 1 ? "1 signature" : `${k} signatures`;
    const seuilFr = `seuil de ${approbation.threshold.required} sur ${approbation.threshold.size} du jeu déclaré par le dossier`;
    const seuilEn = `threshold ${approbation.threshold.required} of ${approbation.threshold.size} of the set declared by the dossier`;
    const approbateursFr = joindreListe(approbation.approvers.map((a) => adr(a, "fr")), "fr");
    const approbateursEn = joindreListe(approbation.approvers.map((a) => adr(a, "en")), "en");
    if (approbation.decision === "refuse") {
      fr.push(` ; l'événement porte le refus de la demande ${approbation.request_hash} (ticket ${approbation.ticket}), signé par ${approbateursFr} (${sig}, ${seuilFr})`);
      en.push(`; the event carries the refusal of request ${approbation.request_hash} (ticket ${approbation.ticket}), signed by ${approbateursEn} (${sig}, ${seuilEn})`);
    } else if (approbation.decision === "expire") {
      fr.push(` ; l'événement porte une demande d'approbation expirée sans signature (${seuilFr})`);
      en.push(`; the event carries an approval request that expired without signature (${seuilEn})`);
    } else {
      fr.push(` ; l'événement porte l'approbation de la demande ${approbation.request_hash} (ticket ${approbation.ticket}), signée par ${approbateursFr} (${sig}, ${seuilFr})`);
      en.push(`; the event carries the approval of request ${approbation.request_hash} (ticket ${approbation.ticket}), signed by ${approbateursEn} (${sig}, ${seuilEn})`);
    }
  }
  // F4, F5, F6
  for (const k of [4, 5, 8]) {
    const prop = propositions[k];
    if (prop) {
      fr.push(` ; ${marquerProposition(prop.fr, "fr")}`);
      en.push(`; ${marquerProposition(prop.en, "en")}`);
    }
  }
  // FK (révision 0.2, EX-6.16) : point de contrôle du journal qui couvre l'événement.
  if (pointDeControle) {
    const k = pointDeControle;
    fr.push(` ; l'événement est couvert par le point de contrôle du journal de taille ${k.tree_size} de sa période (empreinte ${k.checkpoint_hash}, signé par la clé d'enregistreur ${cle(k.key_id, "fr")}, ${PROV[k.provenance_point].fr[2]}), préfixe prouvé de ce manifeste`);
    en.push(`; the event is covered by the journal checkpoint of size ${k.tree_size} of its period (digest ${k.checkpoint_hash}, signed by recorder key ${cle(k.key_id, "en")}, ${PROV[k.provenance_point].en[2]}), a proven prefix of this manifest`);
    if (k.jeton) {
      const j = k.jeton;
      const unite = j.tsu_subject_cn ?? j.tsu_certificate_sha256;
      const quandFr = j.upper_bound ? `${j.upper_bound} UTC` : `${j.gen_time} UTC, à la précision près de la politique ${j.policy}, que le jeton n'indique pas`;
      const quandEn = j.upper_bound ? `${j.upper_bound} UTC` : `${j.gen_time} UTC, within the accuracy of policy ${j.policy}, not stated in the token`;
      fr.push(`, horodaté au plus tard le ${quandFr} selon ${autorite(j.authority, "fr")} (unité ${unite})`);
      en.push(`, time-stamped no later than ${quandEn} according to ${autorite(j.authority, "en")} (unit ${unite})`);
      if (j.qualified) {
        const cadre = j.qualified.framework === "eidas" ? "eIDAS" : "ZertES";
        fr.push(` (horodatage qualifié ${cadre} selon le réviseur (${j.qualified.source}))`);
        en.push(` (${cadre} qualified time-stamp according to the reviewer (${j.qualified.source}))`);
      }
    }
    if (k.bitcoin) {
      const b = k.bitcoin;
      fr.push(`, antérieur à la création du bloc Bitcoin ${b.retained_height} (${b.block_hash}, réseau ${b.network}) sous ${b.confirmations} blocs rattachés au point de contrôle Bitcoin ${b.checkpoint.height} du réviseur${b.network === "regtest" ? " (réseau d'essai, sans valeur de preuve hors des essais)" : ""}`);
      en.push(`, earlier than the creation of Bitcoin block ${b.retained_height} (${b.block_hash}, ${b.network} network) under ${b.confirmations} blocks connected to the reviewer's Bitcoin checkpoint ${b.checkpoint.height}${b.network === "regtest" ? " (test network, no evidential value outside tests)" : ""}`);
    }
    if (k.registre) {
      const r = k.registre;
      fr.push(`, ancré au registre ${registre(r.chain_id, "fr")} au bloc ${r.block_number} (heure déclarée par le bloc : ${r.block_time} UTC) par AttestationRegistry ${r.contract}`);
      en.push(`, anchored in registry ${registre(r.chain_id, "en")} in block ${r.block_number} (time declared by the block: ${r.block_time} UTC) by AttestationRegistry ${r.contract}`);
    }
    if (k.jeton) {
      fr.push(" ; une réécriture postérieure à cet instant serait détectée");
      en.push("; a rewrite after that instant would be detected");
    } else if (k.bitcoin) {
      fr.push(" ; une réécriture postérieure à la création de ce bloc serait détectée");
      en.push("; a rewrite after that block was created would be detected");
    } else {
      fr.push(" ; une réécriture postérieure à l'inclusion de cette ancre serait détectée");
      en.push("; a rewrite after that anchor was included would be detected");
    }
  }
  // FP (révision 0.3, EX-6.19) : partie attestation-perimetre.json déclarée présente.
  if (perimetre) {
    const fp = fragmentPerimetre(perimetre, provenanceEvenement, essai);
    fr.push(fp.fr);
    en.push(fp.en);
  }
  // F7 (avec FK, les éléments des contrôles 4 et 5 se lisent sur le manifeste).
  const nonReussi = (k) => statuts[k].status !== "reussi";
  const auMoinsUnNonExecute = [1, 2, 3, 4, 5, 6, 7, 8].some((k) => statuts[k].status === "non_execute");
  if (auMoinsUnNonExecute) {
    const elements = [];
    const duManifeste = Boolean(pointDeControle);
    if (nonReussi(4) && nonReussi(5)) elements.push(duManifeste ? T("la date de son manifeste (contrôles 4 et 5)", "the date of its manifest (controls 4 and 5)") : T("sa date (contrôles 4 et 5)", "its date (controls 4 and 5)"));
    else if (nonReussi(4)) elements.push(duManifeste ? T("un horodatage de son manifeste par une autorité (contrôle 4)", "a time-stamp of its manifest by an authority (control 4)") : T("un horodatage par une autorité (contrôle 4)", "a time-stamp by an authority (control 4)"));
    else if (nonReussi(5)) elements.push(duManifeste ? T("un ancrage de son manifeste dans Bitcoin (contrôle 5)", "an anchoring of its manifest in Bitcoin (control 5)") : T("un ancrage dans Bitcoin (contrôle 5)", "an anchoring in Bitcoin (control 5)"));
    if (nonReussi(7)) elements.push(T("une approbation (contrôle 7)", "an approval (control 7)"));
    if (nonReussi(8)) elements.push(T("son inscription au registre (contrôle 8)", "its registration in the registry (control 8)"));
    if (elements.length) {
      const joindre = (xs, sep, dernier) => (xs.length === 1 ? xs[0] : xs.slice(0, -1).join(sep) + dernier + xs[xs.length - 1]);
      fr.push(` ; ce dossier ne prouve rien sur ${joindre(elements.map((e) => e.fr), ", sur ", " ni sur ")}`);
      en.push(`; this dossier proves nothing about ${joindre(elements.map((e) => e.en), ", ", " or ")}`);
    }
  }
  // F8
  fr.push(".");
  en.push(".");
  return { fr: fr.join(""), en: en.join("") };
}

/** Instant de l'énoncé (EX-6.11) : RFC 3339 UTC, fraction de seconde seulement si elle est non nulle, sans zéro final. */
export function instantEnonce(ts) {
  return ts.replace(/\.000Z$/, "Z").replace(/(\.[0-9]*?)0+Z$/, "$1Z");
}

/** Provenance d'une clé dans l'énoncé (EX-6.8), au singulier, sans article. */
const PROVENANCE_CLE = {
  ancres: { fr: "fournie par le fichier d'ancres", en: "given by the anchors file" },
  registre: { fr: "inscrite au registre", en: "registered in the registry" },
  dossier: { fr: "déclarée par le dossier", en: "declared by the dossier" },
};

/**
 * Fragment FP de l'énoncé (CT-6 EX-6.19), avec son « ␣;␣ » ou « ;␣ » de tête :
 * attestation retenue (tête, clause d'inscription, clôture), ou non retenue
 * (vérifications AT- en échec, ou non exécutées faute de prérequis).
 * `perimetre` : le résultat de securite.verifierPartieAttestation ;
 * `provenanceCle` : provenance de la clé de l'événement prouvé (`ancres`,
 * `registre`, `dossier`), qui est aussi celle de l'inscription quand AT-6
 * réussit (même clé). Aucun texte libre de l'attestation n'y entre.
 */
export function fragmentPerimetre(perimetre, provenanceCle = "dossier", essai = null) {
  const marque = (x, langue, ensemble) => (ensemble.has(x) ? x + MENTION_ESSAI[langue] : x);
  if (!perimetre.retenue) {
    const ids = (perimetre.nonRetenue ?? []).join(", ");
    if (perimetre.motifNonRetenue === "non_execute") return { fr: ` ; l'attestation de périmètre jointe n'est pas retenue (vérification(s) non exécutée(s) : ${ids})`, en: `; the attached perimeter attestation is not retained (check(s) not run: ${ids})` };
    return { fr: ` ; l'attestation de périmètre jointe n'est pas retenue (vérification(s) en échec : ${ids})`, en: `; the attached perimeter attestation is not retained (failed check(s): ${ids})` };
  }
  const f = perimetre.faits;
  const nb = f.signers.length;
  const sig = nb === 1 ? "1 signature" : `${nb} signatures`;
  let fr = ` ; le périmètre de capture est déclaré, non prouvé, par l'attestation ${f.digest} valable du ${instantEnonce(f.valid_from)} au ${instantEnonce(f.valid_until)}, signée par ${joindreListe(f.signers.map((a) => (essai?.approbateurs.has(minuscule(a)) ? a + MENTION_ESSAI.fr : a)), "fr")} (${sig}, seuil de ${f.required} sur ${f.size} du jeu déclaré par le dossier)`;
  let en = `; the capture perimeter is declared, not proven, by attestation ${f.digest} valid from ${instantEnonce(f.valid_from)} to ${instantEnonce(f.valid_until)}, signed by ${joindreListe(f.signers.map((a) => (essai?.approbateurs.has(minuscule(a)) ? a + MENTION_ESSAI.en : a)), "en")} (${sig}, threshold ${f.required} of ${f.size} of the set declared by the dossier)`;
  const at6 = (perimetre.checks ?? []).find((c) => c.id === "AT-6");
  if (f.inscription) {
    const p = PROVENANCE_CLE[provenanceCle] ?? PROVENANCE_CLE.dossier;
    fr += `, inscrite au journal par l'événement seq ${f.inscription.seq} (clé ${marque(f.inscription.key_id, "fr", essai?.cles ?? new Set())} ${p.fr})`;
    en += `, recorded in the journal by event seq ${f.inscription.seq} (key ${marque(f.inscription.key_id, "en", essai?.cles ?? new Set())} ${p.en})`;
    if (f.inscription.same_policy_version) {
      fr += " sous une version de politique de même nom que celle de cet événement";
      en += " under a policy version with the same name as this event's";
    } else {
      fr += ", sans preuve qu'elle était en vigueur pour cet événement (version de politique différente)";
      en += ", with no proof that it was in force for this event (different policy version)";
    }
  } else if (at6?.status === "non_execute" && at6.reason === "ancre_absente") {
    fr += ", dont l'inscription jointe n'est pas signée par la clé de l'événement prouvé (ni sa date ni son rang ne sont établis)";
    en += ", whose attached inscription is not signed by the proven event's key (neither its date nor its rank is established)";
  } else {
    fr += ", non inscrite au journal (ni sa date ni son rang ne sont établis)";
    en += ", not recorded in the journal (neither its date nor its rank is established)";
  }
  const k = f.exceptions;
  fr += k === 0 ? ", et qui ne déclare aucune exception de capture" : k === 1 ? ", et qui déclare 1 exception de capture" : `, et qui déclare ${k} exceptions de capture`;
  en += k === 0 ? ", and which declares no capture exception" : k === 1 ? ", and which declares 1 capture exception" : `, and which declares ${k} capture exceptions`;
  return { fr, en };
}

// ---------------------------------------------------------------------------
// Rapport JSON (section 8.6)
// ---------------------------------------------------------------------------

/** Bloc `verifier` du rapport : nom, implémentation, version, environnement, schémas employés. */
export function blocVerificateur(schemasEmployes = []) {
  return {
    name: NOM_VERIFICATEUR,
    implementation: "reference_javascript",
    version: VERSION_VERIFICATEUR,
    runtime: `node ${process.version}`,
    schemas: schemasEmployes.map((s) => ({ id: s.id, sha256: s.sha256 })),
  };
}

/** Rapport complet (codes 0, 1, 3), clés dans l'ordre du schéma rapport-verification-v0. */
export function rapportJSON({ verifier, langue, inputs, corps }) {
  return {
    format: FORMAT_RAPPORT,
    version: 0,
    verifier,
    language: langue,
    inputs,
    event: corps.event,
    org_id: corps.org_id,
    journal_id: corps.journal_id,
    period: corps.period,
    controls: corps.controls,
    checks: corps.checks,
    failed_checks: corps.failed_checks,
    blocking_unexecuted: corps.blocking_unexecuted,
    absent_parts: corps.absent_parts,
    warnings: corps.warnings,
    facts: corps.facts,
    verdict: corps.verdict,
    exit_code: corps.exit_code,
    incomplete_reasons: corps.incomplete_reasons,
    statement: corps.statement,
    bound: corps.bound,
  };
}

/** Rapport d'erreur (code 2). */
export function rapportErreur({ verifier, langue, inputs = null, erreur }) {
  return {
    format: FORMAT_RAPPORT,
    version: 0,
    verifier,
    language: langue,
    inputs,
    verdict: null,
    exit_code: 2,
    error: { kind: erreur.kind, message: choisir(erreur.texte, langue) || erreur.message, check: erreur.check ?? null },
  };
}

// ---------------------------------------------------------------------------
// Rapport lisible (section 8.5)
// ---------------------------------------------------------------------------

const ETIQUETTES = {
  fr: {
    titre: "Vérification hors ligne d'un dossier de preuve NOORTRACE (format v0, CT-1 et CT-6)",
    verificateur: "Vérificateur",
    repertoire: "Répertoire",
    index: "Index",
    ancres: "Ancres",
    entetes: "En-têtes",
    pieces: "Pièces",
    second: "2e manifeste",
    evenement: "Événement",
    journal: "Journal",
    periode: "Période",
    point: "Pt de contrôle",
    perimetre: "Périmètre",
    sansEffet: "(sans effet sur le verdict)",
    pointTaille: "taille",
    pointEmpreinte: "empreinte",
    pointHorodate: "horodaté au plus tard",
    controles: "Contrôles de l'architecture :",
    nonReussies: "Vérifications non réussies :",
    toutes: "Vérifications :",
    avertissements: "Avertissements :",
    absentes: "Parties absentes",
    borne: "Borne",
    resultat: "Résultat",
    enonce: "Énoncé",
    aucunAncre: "aucun fichier d'ancres",
    statut: { reussi: "[réussi]", echoue: "[ÉCHEC]", non_execute: "[non exécuté]" },
    nonExecute: "non exécuté",
    outil: "outil",
    a: "à",
  },
  en: {
    titre: "Offline verification of a NOORTRACE evidence dossier (format v0, CT-1 and CT-6)",
    verificateur: "Verifier",
    repertoire: "Directory",
    index: "Index",
    ancres: "Anchors",
    entetes: "Headers",
    pieces: "Pieces",
    second: "2nd manifest",
    evenement: "Event",
    journal: "Journal",
    periode: "Period",
    point: "Checkpoint",
    perimetre: "Perimeter",
    sansEffet: "(no effect on the verdict)",
    pointTaille: "size",
    pointEmpreinte: "digest",
    pointHorodate: "time-stamped no later than",
    controles: "Architecture controls:",
    nonReussies: "Checks not passed:",
    toutes: "Checks:",
    avertissements: "Warnings:",
    absentes: "Absent parts",
    borne: "Bound",
    resultat: "Result",
    enonce: "Statement",
    aucunAncre: "no anchors file",
    statut: { reussi: "[passed]", echoue: "[FAILED]", non_execute: "[not run]" },
    nonExecute: "not run",
    outil: "tool",
    a: "to",
  },
};

/** Rapport lisible d'un rapport JSON (codes 0, 1, 3), dans sa langue. `detail` : toutes les vérifications. */
export function rapportLisible(rapport, { detail = false } = {}) {
  const langue = rapport.language;
  const E = ETIQUETTES[langue];
  const ligne = (etiquette, valeur) => `${etiquette.padEnd(14)}: ${valeur}`;
  // Toute ligne écrite passe par neutraliserTexte (§8.5) : une chaîne du dossier, du fichier d'ancres ou d'un
  // certificat ne porte au terminal ni caractère de commande ni saut de ligne hors de la fin des lignes d'EX-8.6.
  const out = { lignes: [], push(l) { this.lignes.push(neutraliserTexte(l)); } };
  const v = rapport.verifier;
  const inp = rapport.inputs;
  out.push(E.titre);
  out.push(ligne(E.verificateur, `${v.name} ${v.version} (${v.runtime})`));
  out.push(ligne(E.repertoire, inp.dossier.path));
  out.push(ligne(E.index, `dossier.json, SHA-256 ${inp.dossier.index_sha256}`));
  out.push(ligne(E.ancres, inp.anchors ? `${inp.anchors.path}, SHA-256 ${inp.anchors.sha256}` : E.aucunAncre));
  if (inp.bitcoin_headers) out.push(ligne(E.entetes, `${inp.bitcoin_headers.path}, SHA-256 ${inp.bitcoin_headers.sha256}`));
  if (inp.pieces) out.push(ligne(E.pieces, langue === "en" ? `${inp.pieces.path}, ${inp.pieces.files} piece(s) read` : `${inp.pieces.path}, ${inp.pieces.files} pièce(s) lue(s)`));
  if (inp.second_manifest) out.push(ligne(E.second, `${inp.second_manifest.path}, SHA-256 ${inp.second_manifest.sha256}`));
  if (rapport.event) out.push(ligne(E.evenement, `seq ${rapport.event.seq}, hash ${rapport.event.hash}, ts ${rapport.event.ts}${rapport.event.tool ? `, ${E.outil} ${rapport.event.tool}` : ""}`));
  if (rapport.org_id) out.push(ligne(E.journal, `org_id ${rapport.org_id}, journal_id ${rapport.journal_id}`));
  if (rapport.period) out.push(ligne(E.periode, `${instantUnix(rapport.period.period_start)} ${E.a} ${instantUnix(rapport.period.period_end)}, periodHash ${rapport.period.period_hash}`));
  const pt = lignePointDeControle(rapport);
  if (pt) out.push(ligne(E.point, `${E.pointTaille} ${pt.tree_size}, last_seq ${pt.last_seq}, ${E.pointEmpreinte} ${pt.checkpoint_hash}${pt.upper_bound ? `${langue === "en" ? ";" : " ;"} ${E.pointHorodate} ${pt.upper_bound} (K-7)` : ""}`));
  const perim = lignePerimetre(rapport);
  if (perim) out.push(ligne(E.perimetre, perim));
  out.push(E.controles);
  for (const c of rapport.controls) {
    const etat = E.statut[c.status].padEnd(14);
    const libelle = LIBELLES_CONTROLES[c.number][langue];
    let suite = "";
    if (c.status === "non_execute") suite = ` — ${E.nonExecute} (${c.reason})${c.summary ? `${langue === "en" ? ":" : " :"} ${c.summary}` : ""}`;
    else if (c.summary) suite = ` — ${c.summary}`;
    out.push(`  ${etat}${c.number}  ${libelle}${suite}`);
  }
  const listees = rapport.checks.filter((c) => detail || c.status !== "reussi");
  if (listees.length) {
    out.push(detail ? E.toutes : E.nonReussies);
    for (const c of listees) {
      // Une AT- en échec est sans effet sur le verdict (EX-5.11, EX-8.10).
      const statutLu = c.id.startsWith("AT-") && c.status === "echoue" ? `${E.statut.echoue} ${E.sansEffet}` : E.statut[c.status];
      out.push(`  ${statutLu.length >= 14 ? `${statutLu} ` : statutLu.padEnd(14)}${c.id.padEnd(4)} [${c.controls.length ? c.controls.join(", ") : "—"}] ${libelleVerification(c.id, langue)}`);
      const d = [c.detail, c.status === "non_execute" ? `(${c.reason})` : null].filter(Boolean).join(" ");
      if (d) out.push(`${" ".repeat(22)}${d}`);
    }
  }
  if (rapport.warnings.length) {
    out.push(E.avertissements);
    for (const w of rapport.warnings) out.push(`  ${w.id} (${w.check ?? "—"}) ${w.detail}`);
  }
  if (rapport.absent_parts.length) {
    // « Parties absentes » dépasse quatorze caractères : l'étiquette n'est pas complétée, comme dans CT-1.
    const etiquette = langue === "en" ? `${E.absentes.padEnd(14)}: ` : `${E.absentes} : `;
    out.push(etiquette + rapport.absent_parts.map((p) => `${p.file} (${p.reason})`).join(", "));
  }
  if (rapport.bound) out.push(ligne(E.borne, rapport.bound));
  out.push(ligne(E.resultat, ligneResultat(rapport)));
  out.push(ligne(E.enonce, rapport.statement[langue]));
  return out.lignes.join("\n");
}

/**
 * Valeurs de la ligne « Pt de contrôle » (EX-8.8) : partie présente, K-1 et K-2
 * réussies ; prises dans facts.checkpoint quand il est établi, sinon relues dans
 * les détails de K-1 et K-2 (le rapport JSON ne porte pas d'autre champ).
 */
function lignePointDeControle(r) {
  const k = (id) => r.checks.find((c) => c.id === id);
  if (k("K-1")?.status !== "reussi" || k("K-2")?.status !== "reussi") return null;
  const upper = r.checks.find((c) => c.id === "K-7")?.status === "reussi" ? r.facts?.checkpoint?.timestamp?.upper_bound ?? null : null;
  if (r.facts?.checkpoint) return { tree_size: r.facts.checkpoint.tree_size, last_seq: r.facts.checkpoint.last_seq, checkpoint_hash: r.facts.checkpoint.checkpoint_hash, upper_bound: upper };
  const m1 = /tree_size (\d+) \(seq \d+\.\.(\d+)\)/.exec(k("K-1").detail ?? "");
  const m2 = /checkpointHash (0x[0-9a-f]{64})/.exec(k("K-2").detail ?? "");
  if (!m1 || !m2) return null;
  return { tree_size: Number(m1[1]), last_seq: Number(m1[2]), checkpoint_hash: m2[1], upper_bound: upper };
}

/**
 * Valeur de la ligne « Périmètre » (EX-8.10) : seulement quand la partie
 * attestation-perimetre.json est déclarée présente (AT-1 au rapport).
 */
function lignePerimetre(r) {
  if (!r.checks.some((c) => c.id === "AT-1")) return null;
  const en = r.language === "en";
  const f = r.facts?.perimeter;
  const at = r.checks.filter((c) => c.id.startsWith("AT-"));
  if (!f) {
    const echecs = at.filter((c) => c.status === "echoue").map((c) => c.id);
    const ids = (echecs.length ? echecs : at.filter((c) => c.status === "non_execute" && c.reason === "prerequis_en_echec" && c.id !== "AT-7").map((c) => c.id)).join(", ");
    if (!echecs.length) return en ? `attestation not retained (${ids} not run)` : `attestation non retenue (${ids} non exécutée(s))`;
    return en ? `attestation not retained (${ids} failed)` : `attestation non retenue (${ids} en échec)`;
  }
  const nb = f.signers.length;
  const base = en
    ? `declared, not proven: attestation ${f.digest}, from ${instantEnonce(f.valid_from)} to ${instantEnonce(f.valid_until)}, ${nb} signature${nb > 1 ? "s" : ""}, threshold ${f.required} of ${f.size}`
    : `déclaré, non prouvé : attestation ${f.digest}, du ${instantEnonce(f.valid_from)} au ${instantEnonce(f.valid_until)}, ${nb} signature${nb > 1 ? "s" : ""}, seuil de ${f.required} sur ${f.size}`;
  const at6 = at.find((c) => c.id === "AT-6");
  if (f.inscription) return base + (en ? `; recorded at seq ${f.inscription.seq}` : ` ; inscrite au seq ${f.inscription.seq}`);
  if (at6?.reason === "ancre_absente") return base + (en ? "; inscription not tied to the event's key" : " ; inscription non reliée à la clé de l'événement");
  return base + (en ? "; not recorded" : " ; non inscrite");
}

/** Ligne « Résultat » (EX-8.6, point 11). */
function ligneResultat(r) {
  const en = r.language === "en";
  if (r.verdict === "valide") return en ? "VALID — no failed check, no check left unrun without an admitted reason" : "VALIDE — aucune vérification en échec, aucune vérification non exécutée sans raison admise";
  if (r.verdict === "incomplet") {
    const nums = r.controls.filter((c) => r.inputs.required_controls.includes(c.number) && c.status !== "reussi").map((c) => c.number).join(", ");
    // Complément du 2026-11-19 (EX-6.25, EX-8.6 point 11) : contrôles exigés sans valeur de preuve, nommés à part.
    const sv = controlesSansValeur(r).filter((n) => r.inputs.required_controls.includes(n)).join(", ");
    const m = [];
    if (nums) m.push(en ? `required control(s) not passed: ${nums}` : `contrôle(s) exigé(s) non réussi(s) : ${nums}`);
    if (sv) m.push(en ? `required control(s) without evidential value (test piece): ${sv}` : `contrôle(s) exigé(s) sans valeur de preuve (pièce d'essai) : ${sv}`);
    // Complément du 2026-11-23 (EX-6.26, EX-8.6 point 11) : les avertissements de pièce d'essai, un par couple
    // (identifiant, vérification), dans l'ordre du rapport ; un rapport antérieur au complément n'a pas le membre.
    if ((r.incomplete_reasons ?? []).includes("piece_essai")) {
      const pieces = [...new Set(r.warnings.filter((w) => estAvertissementEssai(w.id)).map((w) => (w.check ? `${w.id} (${w.check})` : w.id)))].join(", ");
      m.push(en ? `rests on test pieces: ${pieces}` : `repose sur des pièces d'essai : ${pieces}`);
    }
    // Complément du 2026-12-27 (EX-6.26, EX-8.6 point 11) : ce que le réviseur n'a pas fourni lui-même.
    if ((r.incomplete_reasons ?? []).includes("confiance_non_ancree")) {
      const c = confianceNonAncree(r);
      const quoi = [];
      if (c.controles.length) quoi.push(en ? `control(s) not run for want of an anchor: ${c.controles.join(", ")}` : `contrôle(s) non exécuté(s) faute d'ancre : ${c.controles.join(", ")}`);
      if (c.cles_du_dossier) quoi.push(en ? "recorder key taken from the folder, not from the anchors" : "clé d'enregistreur prise dans le dossier, non dans les ancres");
      m.push((en ? "trust not anchored by the reviewer: " : "confiance non ancrée par le réviseur : ") + quoi.join(en ? ", " : ", "));
    }
    return (en ? "INCOMPLETE — " : "INCOMPLET — ") + m.join(en ? "; " : " ; ");
  }
  const morceaux = [];
  if (r.failed_checks.length) morceaux.push(en ? `failed check(s): ${r.failed_checks.join(", ")}` : `vérification(s) en échec : ${r.failed_checks.join(", ")}`);
  if (r.blocking_unexecuted.length) morceaux.push(en ? `check(s) not run without an admitted reason: ${r.blocking_unexecuted.join(", ")}` : `vérification(s) non exécutée(s) sans raison admise : ${r.blocking_unexecuted.join(", ")}`);
  return (en ? "INVALID — " : "INVALIDE — ") + morceaux.join(en ? "; " : " ; ");
}

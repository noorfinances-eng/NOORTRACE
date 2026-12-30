// Vérifications et ressources communes aux commandes de l'agent : OP-2 puis
// OP-1 (CT-4 §7.3 : « OP-2 avant OP-1 »), clés des comptes de l'exploitant
// par rôle (EX-3.1, EX-7.3), dossier du client, lectures d'état du registre
// des jeux (`isRegistered`, `curatorSetOf`, `admin`), confirmations hors
// bande (EX-7.26), provision d'un dossier (OP-4 : EX-4.19, EX-4.20, EX-8.20 ;
// revue de l'étape 8 : l'outil de référence la recalcule depuis
// `fees` du manifeste et compare `funder` à la trésorerie).

import fs from "node:fs";
import { concatener, estHex, hexVersOctets, keccak256, octetsVersHex, utf8 } from "@noortrace/noyau";
import { textePreuveFiche } from "../../commun/fiche-controle.mjs";
import * as R from "@noortrace/ancrage/registre";
import { op1, op2, lecture } from "../reseau.mjs";
import { signataire, ErreurReference, MESSAGE_REFERENCE_NON_RESOLUE, referenceDeTravail } from "../cles.mjs";
import { lireDossier } from "../dossier.mjs";
import * as J from "../jeu.mjs";
import { ajouterLigne, lireLignes } from "../donnees.mjs";
import { ecrireHorodatage } from "@noortrace/noyau";

/** Rôle d'un compte de l'exploitant dans la configuration → rôle de `accounts` du manifeste (EX-3.1). */
export const ROLES_MANIFESTE = Object.freeze({ deployeur: "deployeur", administrateur: "administrateur_registre", tresorerie: "tresorerie", relayeur: "relayeur" });

const ZERO20 = "0x" + "00".repeat(20);

/** `keccak256(utf8(s))` en hexadécimal. */
export const keccakTexte = (s) => octetsVersHex(keccak256(utf8(s)));

/** OP-2 puis OP-1 (EX-4.9) ; consignés dans la sortie, ou arrêt de la commande. */
export async function prealables(ctx, sortie) {
  const r2 = await op2(ctx.rpc, { nature: ctx.instance.nature });
  // Un point injoignable arrête tout ; un index de suiveur est consigné, OP-1 s'exécute encore, puis la commande
  // s'arrête sur la première vérification en échec (même conduite que l'outil de référence).
  if (!r2.ok && r2.code !== "noeud_suiveur") sortie.echec("OP-2", "inutilisable", r2.code, r2.detail);
  if (r2.ok) sortie.reussie("OP-2");
  else sortie.noter("OP-2", "echoue", r2.detail);
  if (ctx.instance.manifeste === null) {
    // EX-7.2 : sans manifeste, seul le réseau de développement (0x84c) est admis.
    const c = await ctx.rpc.appelerPremier("eth_chainId", []).catch(() => null);
    if (!c || c.erreur || c.resultat !== "0x84c") sortie.arreter("refuse", "reseau_non_developpement", "OP-1", `eth_chainId ${c?.resultat ?? "illisible"} : sans manifeste, seul le réseau de développement 0x84c est admis (EX-7.2)`);
  }
  const r1 = await op1(ctx.rpc, ctx.instance, { attendre: ctx.attendre });
  if (!r1.ok) {
    const resultat = r1.code === "noeud_injoignable" || r1.code === "inutilisable" ? "inutilisable" : /^certificat_/.test(r1.code) ? "incertain" : "refuse";
    if (!r2.ok) sortie.noter("OP-1", "echoue", r1.detail);
    else sortie.echec("OP-1", resultat, r1.code === "inutilisable" ? "certificat_indisponible" : r1.code, r1.detail);
  } else sortie.reussie("OP-1");
  if (!r2.ok) sortie.arreter("refuse", r2.code, "OP-2", r2.detail);
}

/**
 * Référence de la clé d'un rôle : celle du travail (ramenée à sa référence
 * effective par `referenceDeTravail` : fichier du répertoire de clés de
 * l'agent ou alias de sa configuration, CT-4 EX-7.25), sinon celle de la
 * configuration (`comptes.<rôle>`, ou `comptes.exploitant` qui tient les
 * quatre rôles sur les réseaux 2124 et 31337, EX-7.3). Rend `{ reference,
 * role, alias }` ou null ; lève `ErreurReference` pour une référence de
 * travail refusée.
 */
export function referenceRole(ctx, role, reference = null) {
  if (reference) {
    const r = referenceDeTravail(role, reference, ctx.config.cles);
    return { reference: r.reference, role, alias: r.alias };
  }
  const c = ctx.config.comptes ?? {};
  if (c[role]) return { reference: c[role], role, alias: null };
  if (c.exploitant) return { reference: c.exploitant, role: "exploitant", alias: null };
  return null;
}

/**
 * Résout la clé d'un rôle ; arrêt `usage` si aucune n'est désignée ou si la
 * référence ne se résout pas. Une référence résolue est consignée
 * (`reference_employee` : travail, client, rôle, référence effective, alias,
 * jamais la clé) : la recherche d'EX-7.21 du paquet porte sur les références
 * qu'ont employées les travaux du client. Une référence qui ne se résout pas
 * rend à l'interface le seul message `MESSAGE_REFERENCE_NON_RESOLUE` ; le
 * détail (forme, motif, jamais une valeur) va au journal de l'agent
 * (`reference_non_resolue`), CT-4 EX-7.25. Les refus
 * d'EX-7.3 (`reseau_non_developpement`), qui ne dépendent que de la nature
 * de l'instance et de la forme, gardent leur message.
 */
export function cleRole(ctx, sortie, role, reference = null, { option = role } = {}) {
  const nonResolue = (e, r) => {
    ctx.consigner?.("reference_non_resolue", { id: ctx.travailId ?? null, slug: ctx.slug ?? null, role: r?.role ?? role, forme: r ? String(r.reference).split(":")[0] : null, detail: String(e.detail ?? e.message).slice(0, 300) });
    sortie.arreter("inutilisable", "usage", null, MESSAGE_REFERENCE_NON_RESOLUE);
  };
  let r;
  try {
    r = referenceRole(ctx, role, reference);
  } catch (e) {
    if (e instanceof ErreurReference) nonResolue(e, null);
    throw e;
  }
  if (!r) sortie.arreter("inutilisable", "usage", null, `${option} (ou exploitant sur le réseau de développement) est obligatoire`);
  try {
    const s = signataire(r.reference, { role: r.role, nature: ctx.instance.nature, evmChainId: ctx.instance.evmChainId });
    ctx.consigner?.("reference_employee", { id: ctx.travailId ?? null, slug: ctx.slug ?? null, role: r.role, reference: r.reference, alias: r.alias });
    return s;
  } catch (e) {
    if (e instanceof ErreurReference) {
      if (e.code === "reseau_non_developpement") sortie.arreter("refuse", "reseau_non_developpement", null, e.message);
      nonResolue(e, r);
    }
    throw e;
  }
}

/**
 * OP-5, première partie : l'adresse de la clé d'un rôle est celle de son rôle
 * dans `accounts` du manifeste à la tête (EX-3.1) ; hors du réseau de
 * développement, deux rôles n'ont pas la même adresse. Rend null ou le
 * message d'écart.
 */
export function ecartCompte(ctx, role, adresse) {
  const attendu = ctx.instance.comptes[ROLES_MANIFESTE[role]];
  const nom = { deployeur: "déployeur", administrateur: "administrateur du registre", tresorerie: "trésorerie", relayeur: "relayeur" }[role];
  if (!attendu) return `aucun compte de rôle ${ROLES_MANIFESTE[role]} dans le manifeste`;
  if (attendu !== adresse) return `${nom} ${adresse} ≠ compte de rôle ${ROLES_MANIFESTE[role]} ${attendu}`;
  return null;
}

/** Hors du réseau de développement, deux rôles employés n'ont pas la même adresse (EX-3.1). */
export function ecartRolesDistincts(ctx, adresses) {
  if (ctx.instance.nature === "developpement") return null;
  const vus = new Map();
  for (const [role, a] of Object.entries(adresses)) {
    if (vus.has(a)) return `${vus.get(a)} et ${role} sous la même adresse ${a} hors du réseau de développement (EX-3.1)`;
    vus.set(a, role);
  }
  return null;
}

/** Provision `P_k = provision_days × b_k + gas_limit` (EX-4.19), depuis les frais du manifeste. */
export function provision(fees, budget) {
  return BigInt(fees.provision_days) * BigInt(budget) + BigInt(fees.gas_limit);
}

/** Budget journalier au-delà de `fees.max_daily_budget_gas` (EX-8.20) ; un plafond nul ou absent n'en est pas un (`normaliserFees`). */
export function budgetAuDelaDuPlafond(fees, budget) {
  const plafond = fees.max_daily_budget_gas;
  return plafond !== undefined && plafond !== null && BigInt(budget) > BigInt(plafond);
}

/**
 * OP-4, provision d'un dossier d'inscription (point commun de la préparation
 * et de l'exécution, comme `inscrire-client --preparer` et `--dossier` de
 * l'outil) : `funding.funder` est le compte de rôle `tresorerie` du
 * manifeste (`compte_inattendu`), `daily_budget_gas` ne dépasse pas le
 * plafond et `amount_wei` est `P_k` recalculé depuis `fees` du manifeste
 * (`provision_excessive`) ; la provision versée est toujours celle recalculée,
 * jamais celle du dossier. Échec de la vérification OP-4 sinon.
 */
export function controlerProvisionDossier(ctx, sortie, { funder, budget, amountWei }) {
  const tresorerie = ctx.instance.comptes.tresorerie ?? null;
  if (!tresorerie) sortie.echec("OP-4", "refuse", "compte_inattendu", "aucun compte de rôle tresorerie dans le manifeste");
  if (funder !== tresorerie) sortie.echec("OP-4", "refuse", "compte_inattendu", `funding.funder ${funder} ≠ compte de rôle tresorerie ${tresorerie} du manifeste (EX-4.19)`);
  if (budgetAuDelaDuPlafond(ctx.instance.fees, budget)) sortie.echec("OP-4", "refuse", "provision_excessive", `funding.daily_budget_gas ${budget} au-delà de fees.max_daily_budget_gas ${ctx.instance.fees.max_daily_budget_gas} du manifeste (EX-8.20)`);
  const attendu = provision(ctx.instance.fees, budget);
  if (amountWei !== null && BigInt(amountWei) !== attendu) sortie.echec("OP-4", "refuse", "provision_excessive", `funding.amount_wei ${amountWei} ≠ provision_days × daily_budget_gas + gas_limit = ${attendu} wei recalculée depuis fees du manifeste (EX-4.19, EX-4.20)`);
  return attendu;
}

/** Lit le dossier du client ; arrêt `entree_illisible` (OP-4) s'il est hors de son schéma, `usage` s'il manque. */
export function dossierClient(ctx, sortie) {
  if (!fs.existsSync(ctx.client.dossier)) sortie.arreter("inutilisable", "usage", null, `aucun dossier pour le client ${ctx.slug}`);
  const l = lireDossier(ctx.client.dossier);
  if (l.erreur) sortie.echec("OP-4", "inutilisable", "entree_illisible", l.erreur);
  return l.dossier;
}

/** Lectures d'état du registre des jeux et d'un jeu, à une hauteur (`latest` par défaut). */
export const etat = {
  async isRegistered(ctx, orgId, h = "latest") {
    return J.decoderMot(await lecture(ctx.rpc, ctx.instance.contrats.curator_set_registry, J.encoderIsRegistered(orgId), h)) === 1n;
  },
  async curatorSetOf(ctx, orgId, h = "latest") {
    const a = J.decoderAdresse(await lecture(ctx.rpc, ctx.instance.contrats.curator_set_registry, J.encoderCuratorSetOf(orgId), h));
    if (a === null) throw new R.ErreurLecture("retour_illisible", "curatorSetOf illisible");
    return a;
  },
  async adminRegistre(ctx, h = "latest") {
    const a = J.decoderAdresse(await lecture(ctx.rpc, ctx.instance.contrats.curator_set_registry, J.encoderAdmin(), h));
    if (a === null) throw new R.ErreurLecture("retour_illisible", "admin() illisible");
    return a;
  },
  async adminJeu(ctx, jeu, h = "latest") {
    return J.decoderAdresse(await lecture(ctx.rpc, jeu, J.encoderAdmin(), h));
  },
  async seuil(ctx, jeu, h = "latest") {
    return J.decoderMot(await lecture(ctx.rpc, jeu, J.encoderGetThreshold(), h));
  },
  async taille(ctx, jeu, h = "latest") {
    return J.decoderMot(await lecture(ctx.rpc, jeu, J.encoderGetCuratorCount(), h));
  },
  async estMembre(ctx, jeu, a, h = "latest") {
    return J.decoderMot(await lecture(ctx.rpc, jeu, J.encoderIsCurator(a), h)) === 1n;
  },
};

/**
 * Confirmations hors bande inscrites et non consommées pour une opération et
 * une clé de chaîne d'une organisation (EX-7.26). Une confirmation n'autorise
 * qu'un approvisionnement (relecture de l'étape 6, R4 : EX-7.26 et EX-8.21
 * demandent la confirmation avant *tout* approvisionnement) : le versement
 * qui s'en sert la consomme par une ligne `{ consommation, travail, org_id,
 * cle_chaine, instant }` du même registre, en ajout seul. Complément du
 * 2026-11-25 : la confirmation de la fiche de contrôle des adresses des
 * approbateurs (opération `jeu_approbateurs`) a pour objet l'empreinte de la
 * fiche (`ficheSha256`), et n'autorise que le déploiement du jeu de cette
 * fiche.
 */
export function confirmationsPour(ctx, { operations, orgId, cleChaine = null, digest = null, ficheSha256 = null, membresFiche = null }) {
  const lignes = lireLignes(ctx.donnees.confirmations);
  const consommees = new Set(lignes.filter((l) => typeof l.consommation === "string").map((l) => l.consommation));
  const objet = (o) => (ficheSha256 !== null ? o?.fiche_sha256 === ficheSha256 : digest !== null ? o?.digest === digest : o?.cle_chaine === cleChaine);
  // Audit du 2026-12-01, constat W-1 : quand `membresFiche` est donné (instance de production), seule compte une
  // confirmation de la fiche qui porte la signature de chaque approbateur, revérifiée ici à chaque lecture.
  const prouvee = (c) => membresFiche === null || ecartPreuveFiche(c, membresFiche) === null;
  return lignes.filter((c) => typeof c.id === "string" && !consommees.has(c.id) && operations.includes(c.operation) && c.objet?.org_id === orgId && objet(c.objet) && prouvee(c));
}

/**
 * Preuve venue du client sur la fiche de contrôle (audit du 2026-12-01, constat W-1) : la confirmation porte une
 * signature par approbateur sur le TEXTE `textePreuveFiche(objet, adresse)`, que son portefeuille lui a affiché
 * (`personal_sign`, EIP-191 version 0x45 sur les octets du texte), chacune canonique et recouvrant son adresse, et
 * les adresses signataires sont exactement celles du jeu (`membres`). Rend null si la preuve tient, sinon ce qui manque.
 * Une signature ne se fabrique pas sans la clé de l'approbateur : l'exploitant seul ne peut pas produire cette preuve.
 */
export function ecartPreuveFiche(confirmation, membres) {
  const s = confirmation?.signatures;
  if (!Array.isArray(s) || s.length === 0) return "la confirmation ne porte aucune signature d'approbateur";
  const attendues = [...new Set((Array.isArray(membres) ? membres : []).map((a) => String(a).toLowerCase()))].sort();
  if (attendues.length === 0) return "le dossier ne porte aucun approbateur";
  const signataires = s.map((x) => (typeof x?.adresse === "string" ? x.adresse.toLowerCase() : "")).sort();
  if (new Set(signataires).size !== signataires.length) return "une adresse signe plus d'une fois";
  if (JSON.stringify(signataires) !== JSON.stringify(attendues)) return "les adresses signataires ne sont pas exactement celles des approbateurs de la fiche";
  for (const x of s) {
    let texte;
    try {
      texte = textePreuveFiche(confirmation.objet, x.adresse);
    } catch {
      return "objet de la confirmation illisible";
    }
    if (typeof x.signature !== "string" || !signatureTexteRecouvre(texte, x.signature.toLowerCase(), x.adresse.toLowerCase())) return `la signature de ${String(x.adresse).toLowerCase()} ne recouvre pas cette adresse sur cette fiche`;
  }
  return null;
}

/**
 * Vrai si `signatureHex` (65 octets `r ‖ s ‖ v`, forme basse, v ∈ {27, 28}, comme en CT-1 §6.3) est la signature
 * `personal_sign` du texte par `adresse` : la clé recouvrée sur keccak256(0x19 ‖ « Ethereum Signed Message:\n » ‖
 * décimal(longueur en octets) ‖ octets UTF-8 du texte) donne cette adresse. Toute forme hors norme rend faux.
 */
export function signatureTexteRecouvre(texte, signatureHex, adresse) {
  if (typeof texte !== "string" || !estHex(signatureHex, 65) || !estHex(adresse, 20)) return false;
  const sig = hexVersOctets(signatureHex, 65);
  const v = sig[64];
  if (v !== 27 && v !== 28) return false;
  const octets = utf8(texte);
  const condense = keccak256(concatener(Uint8Array.of(0x19), utf8(`Ethereum Signed Message:\n${octets.length}`), octets));
  const publique = R.recouvrerClePublique65(condense, concatener(sig.subarray(0, 64), Uint8Array.of(v - 27)));
  return publique !== null && R.adresseDepuisClePublique(publique) === adresse;
}

/** Aucune confirmation non consommée au moment d'un versement : le travail est refusé, sans sortie (EX-7.26). */
export class ConfirmationAbsente extends Error {
  constructor(message) {
    super(message);
    this.name = "ConfirmationAbsente";
  }
}

/**
 * La plus ancienne confirmation non consommée qui autorise une opération
 * (EX-7.26), sans la consommer ; lève `ConfirmationAbsente` s'il n'y en a pas
 * (l'agent ne croit pas l'admission faite à la remise). Sa `piece_sha256`
 * (le SHA-256 de la pièce qui porte la confirmation, saisi par l'exploitant
 * qui l'a recueillie) est ce que l'outil de référence rend dans
 * `outputs.confirmation_sha256` d'`approvisionner` et d'`administrer-jeu`
 * depuis `--confirmation <fichier>` (CT-4 EX-8.21, revue de l'étape 8),
 * y compris quand rien n'est versé (`deja_fait`) ; l'agent le rend de
 * même (EX-7.24).
 */
export function confirmationRequise(ctx, { operations, orgId, cleChaine = null, digest = null, ficheSha256 = null, membresFiche = null }) {
  const c = confirmationsPour(ctx, { operations, orgId, cleChaine, digest, ficheSha256, membresFiche })[0];
  if (!c) throw new ConfirmationAbsente(messageConfirmationAbsente({ orgId, cleChaine, digest, ficheSha256, membresFiche }));
  return c;
}

/** La mention fixée par EX-7.26 (« confirmation hors bande absente »), suivie de l'opération et de son objet. */
export function messageConfirmationAbsente({ orgId, cleChaine = null, digest = null, ficheSha256 = null, membresFiche = null }) {
  // En production (constat W-1) : la mention fixée, puis ce que la confirmation doit porter.
  if (ficheSha256 !== null && membresFiche !== null) return `confirmation hors bande absente pour le jeu d'approbateurs de ${orgId} (fiche de contrôle ${ficheSha256}) (EX-7.26) : en production, elle doit porter la signature de chaque approbateur sur cette fiche`;
  if (ficheSha256 !== null) return `confirmation hors bande absente pour le jeu d'approbateurs de ${orgId} (fiche de contrôle ${ficheSha256}) (EX-7.26)`;
  if (digest !== null) return `confirmation hors bande absente pour la demande d'administration du jeu ${digest} (EX-7.26)`;
  return `confirmation hors bande absente pour l'approvisionnement de ${cleChaine} (EX-7.26)`;
}

/**
 * Consomme, juste avant un versement ou un relais, la plus ancienne
 * confirmation non consommée qui l'autorise (`confirmationRequise`) ; rend la
 * confirmation consommée.
 */
export function consommerConfirmation(ctx, { operations, orgId, cleChaine = null, digest = null, ficheSha256 = null, membresFiche = null }) {
  const c = confirmationRequise(ctx, { operations, orgId, cleChaine, digest, ficheSha256, membresFiche });
  const objet = ficheSha256 !== null ? { fiche_sha256: ficheSha256 } : digest !== null ? { digest } : { cle_chaine: cleChaine };
  ajouterLigne(ctx.donnees.confirmations, { consommation: c.id, travail: ctx.travailId, org_id: orgId, ...objet, instant: ecrireHorodatage(ctx.horloge.murale()) });
  return c;
}

export { ZERO20 };

// Revue de sécurité interne de l'étape 8 : certificat de commit
// borné à la capture (CT-4 CP-4 ; CT-6 §15.1). Un certificat rendu par un
// validateur avec un membre inconnu de 2 Mio passait CP-1 à CP-6 et grossissait
// `certificat-commit.json` du dossier ; il est refusé à CP-4 (`certificat_invalide`),
// aucun fichier n'est écrit, et la capture réussit dès qu'un validateur honnête
// répond.

import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sha256, utf8 } from "@noortrace/noyau";
import * as R from "@noortrace/ancrage/registre";
import { NoeudFactice, validateursEssai } from "./fixtures/ancrage-registre/noeud-factice.mjs";

const RACINE = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const lireJson = (p) => JSON.parse(fs.readFileSync(path.join(RACINE, p), "utf8"));
const CONSTANTES = lireJson("spec/vecteurs/ct-4/constantes.json");
const POINTS = ["http://127.0.0.1:8645", "http://127.0.0.1:8646", "http://127.0.0.1:8647", "http://127.0.0.1:8648"];
const CONTRATS = { attestation_registry: CONSTANTES.contracts.attestation_registry, period_registry: CONSTANTES.contracts.period_registry, recorder_registry: CONSTANTES.contracts.recorder_registry };
const ORG4 = CONSTANTES.organisation.org_id;
const JOURNAL_REF = "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b";
const K2 = "0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff";
const CLE = new R.SignataireChaineFichier(sha256(utf8("noortrace/ancrage/test/cle-chaine-certificat")));
const ED25519_01 = CONSTANTES.recorders[0].public_key;

describe("ancrage, revue de sécurité de l'étape 8 : certificat de commit borné à la capture (CT-4 CP-4)", function () {
  this.timeout(60000);
  const REPERTOIRES = [];
  after(function () {
    for (const r of REPERTOIRES) fs.rmSync(r, { recursive: true, force: true });
  });

  it("un certificat gonflé d'un membre inconnu de 2 Mio est refusé à CP-4 (certificat_invalide, borne nommée), rien n'est écrit ; les validateurs redevenus honnêtes : capture", async function () {
    const noeud = new NoeudFactice({ validateurs: validateursEssai(CONSTANTES), points: POINTS, contrats: CONTRATS });
    const honnete = noeud.transport();
    const etat = { ment: true };
    const transport = async ({ url, octets, delaiMs, tailleMax }) => {
      const requete = JSON.parse(Buffer.from(octets).toString("utf8"));
      const reponse = JSON.parse(Buffer.from((await honnete({ url, octets, delaiMs, tailleMax })).octets).toString("utf8"));
      const finale = etat.ment && requete.method === "noor_getCommitCertificate" && reponse.result ? { ...reponse, result: { ...reponse.result, inconnu: "x".repeat(2 * 1024 * 1024) } } : reponse;
      return { status: 200, octets: new TextEncoder().encode(JSON.stringify(finale)) };
    };
    const rpc = new R.ClientRpc({ points: POINTS, transport, identifiants: Object.fromEntries(POINTS.map((p, k) => [p, `v${k + 1}`])) });
    const repertoire = fs.mkdtempSync(path.join(os.tmpdir(), "ancrage-revue-certificat-"));
    REPERTOIRES.push(repertoire);
    let monotone = 0;
    const horloge = { murale: () => Date.UTC(2026, 10, 9, 12, 0, 0) + monotone, monotone: () => monotone };
    const attendre = async (ms) => { monotone += ms; };
    const jeux = { validators: validateursEssai(CONSTANTES).validators, source: "jeu d'essai de CT-4 annexe A.2" };
    const instance = { evmChainId: 2124, bftChainId: "noortrace-2124-dev", contrats: CONTRATS, fees: { gas_limit: 3000000, gas_limit_max: 16777216 }, jeux };
    const nouvelEnvoyeur = () => new R.Envoyeur({ rpc, repertoireEnvois: repertoire, instance, horloge, attendre, delais: { recuMs: 60000, sondageMs: 500 }, journal: () => {} });
    noeud.approvisionner(CLE.adresse(), 4719000000n);
    noeud.inscrire({ orgId: ORG4, chainKey: CLE.adresse(), ed25519PubKey: ED25519_01, journalId: JOURNAL_REF });
    const ancre = (envoyeur) => envoyeur.ancrer({ orgId: ORG4, journalId: JOURNAL_REF, objet: K2, docType: R.DOC_TYPE_POINT_DE_CONTROLE, cle: CLE });

    expect(R.BORNES_CAPTURE.certificat).to.equal(1024 * 1024);
    const r1 = await ancre(nouvelEnvoyeur());
    expect(r1.type, JSON.stringify(r1).slice(0, 400)).to.equal("echec_registre");
    expect(r1.data.code).to.equal("certificat_invalide");
    expect(r1.outputs?.message ?? "").to.match(/au-delà de 1048576/);
    expect(fs.readdirSync(repertoire).filter((n) => n.startsWith("certificat-")), "aucun certificat gonflé n'est écrit").to.deep.equal([]);
    etat.ment = false;
    const r2 = await ancre(nouvelEnvoyeur());
    expect(r2.type, JSON.stringify(r2).slice(0, 400)).to.equal("inclusion_registre");
    const certificat = fs.readdirSync(repertoire).find((n) => n.startsWith("certificat-"));
    expect(certificat).to.not.equal(undefined);
    expect(fs.statSync(path.join(repertoire, certificat)).size).to.be.below(R.BORNES_CAPTURE.certificat);
  });
});

describe("ancrage : certificat de commit d'un jeu de validateurs post-quantique (CT-6 EX-11.7 et EX-11.8, compléments du 2026-12-27)", function () {
  this.timeout(60000);
  const dossier = "test/fixtures/certificat-commit/post-quantique";
  const certificat = lireJson(`${dossier}/certificat-3.json`);
  const validateurs = lireJson(`${dossier}/validators.json`);
  const attendu = (jeu) => ({ bftChainId: "noortrace-2124-dev", hauteur: 3n, blockHash: certificat.result.blockHash, jeu });
  const simple = ({ id, pubKeyHex }) => ({ id, pubKeyHex });
  // Remplace le sigPq d'une ligne sans toucher au reste de ses octets.
  const avecSigPq = (ligne, f) => ligne.replace(/,"sigPq":"([^"]*)"}$/, (_, b64) => {
    const n = f(Buffer.from(b64, "base64"));
    return n === null ? "}" : `,"sigPq":"${Buffer.from(n).toString("base64")}"}`;
  });
  const modifie = (f, quoi = "precommits") => {
    const c = structuredClone(certificat);
    if (quoi === "precommits") c.result.precommits[0].line = avecSigPq(c.result.precommits[0].line, f);
    else c.result.proposal.line = avecSigPq(c.result.proposal.line, f);
    return c;
  };

  it("le certificat réel d'un réseau à quatre validateurs post-quantiques passe : jeu reconnu post-quantique, hachage du jeu égal, quatre signataires, aucune ligne non canonique", function () {
    const jeu = R.lireJeu(validateurs);
    expect(jeu.postQuantique).to.equal(true);
    expect(R.hachageJeuHex(jeu)).to.equal(certificat.result.valsetHash);
    const r = R.verifierCertificat(certificat, attendu(jeu));
    expect(r.raison).to.equal(null);
    expect(r.ok).to.equal(true);
    expect([...r.signataires].sort()).to.deep.equal(["v1", "v2", "v3", "v4"]);
    expect(r.avertissements).to.deep.equal([]);
    expect(r.proposition.domain).to.equal(R.DOMAINE_BFT_V2);
    expect(r.proposition.sigPq.length).to.equal(R.TAILLE_SIGNATURE_PQ);
  });

  it("la seconde signature est exigée : sigPq altéré, absent, vide ou tronqué → certificat_invalide, sur un precommit comme sur la proposition", function () {
    const jeu = R.lireJeu(validateurs);
    for (const [nom, f, motif] of [
      ["altéré", (b) => { b[100] ^= 1; return b; }, /signature post-quantique invalide/],
      ["absent", () => null, /signature post-quantique absente ou de longueur différente de 3309 octets/],
      ["vide", () => Buffer.alloc(0), /signature post-quantique absente ou de longueur différente de 3309 octets/],
      ["tronqué", (b) => b.subarray(0, 3308), /signature post-quantique absente ou de longueur différente de 3309 octets/],
    ]) {
      for (const quoi of ["precommits", "proposition"]) {
        const r = R.verifierCertificat(modifie(f, quoi), attendu(jeu));
        expect(r.ok, `${nom} ${quoi}`).to.equal(false);
        expect(r.motif, `${nom} ${quoi}`).to.equal("certificat_invalide");
        expect(r.raison, `${nom} ${quoi}`).to.match(motif);
      }
    }
  });

  it("le jeu décide du domaine : privé de ses clés post-quantiques, il n'a plus le hachage du certificat ; mixte, clé partagée, mal formée ou de mauvaise taille : jeu refusé", function () {
    const sans = R.lireJeu({ validators: validateurs.validators.map(simple) });
    expect(sans.postQuantique).to.equal(false);
    expect(R.hachageJeuHex(sans)).to.not.equal(certificat.result.valsetHash);
    expect(R.verifierCertificat(certificat, attendu(sans)).raison).to.equal("valsetHash différent du jeu");
    const v = validateurs.validators;
    expect(R.lireJeu({ validators: [v[0], simple(v[1])] })).to.equal(null);
    expect(R.lireJeu({ validators: [v[0], { ...v[1], pqPubKeyHex: v[0].pqPubKeyHex }] })).to.equal(null);
    expect(R.lireJeu({ validators: [{ ...v[0], pqPubKeyHex: v[0].pqPubKeyHex.slice(0, -2) }] })).to.equal(null);
    expect(R.lireJeu({ validators: [{ ...v[0], pqPubKeyHex: v[0].pqPubKeyHex.toUpperCase().replace("0X", "0x") }] })).to.equal(null);
    expect(R.lireJeu({ validators: [{ ...v[0], pqPubKeyHex: 7 }] })).to.equal(null);
    // Le jeu d'essai du domaine 1 garde son hachage et son domaine.
    const v1 = R.lireJeu(validateursEssai(CONSTANTES));
    expect(v1.postQuantique).to.equal(false);
  });

  it("une ligne du domaine 1 qui porte un sigPq est refusée ; le condensé du domaine 2 diffère de celui du domaine 1", function () {
    const champs = { chainId: "c", type: "CONS_PRECOMMIT", validatorId: "v1", valsetHash: new Uint8Array(32), height: 1n, round: 0n, blockHash: new Uint8Array(32), bodyHash: new Uint8Array(32) };
    expect(Buffer.from(R.condenseEnveloppe({ ...champs, domain: R.DOMAINE_BFT_V2 })).equals(Buffer.from(R.condenseEnveloppe({ ...champs, domain: R.DOMAINE_BFT })))).to.equal(false);
    expect(Buffer.from(R.condenseEnveloppe(champs)).equals(Buffer.from(R.condenseEnveloppe({ ...champs, domain: R.DOMAINE_BFT })))).to.equal(true);
    // Certificat réel du domaine 1 (fixture du réseau de développement) : valide tel quel, refusé dès qu'une ligne reçoit un sigPq.
    const c1 = lireJson("test/fixtures/certificat-commit/certificat-8316.json");
    const jeu1 = R.lireJeu(lireJson("test/fixtures/certificat-commit/validators.json"));
    const att1 = { bftChainId: c1.result.chainId, hauteur: BigInt(c1.result.height), blockHash: c1.result.blockHash, jeu: jeu1 };
    expect(R.verifierCertificat(c1, att1).ok).to.equal(true);
    const greffe = structuredClone(c1);
    greffe.result.precommits[0].line = greffe.result.precommits[0].line.replace(/}$/, `,"sigPq":"AAAA"}`);
    expect(R.verifierCertificat(greffe, att1).raison).to.match(/signature post-quantique inattendue sur une ligne du domaine 1/);
  });
});

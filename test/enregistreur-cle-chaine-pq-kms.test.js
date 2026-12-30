// Clé ML-DSA-65 de la clé de chaîne gardée par AWS KMS (CT-2 EX-11.19,
// `pq_key` ; seconde signature des transactions de noorchain 2.1). Le service
// est ici un serveur HTTP local qui parle le protocole JSON d'AWS KMS pour
// `GetPublicKey` et `Sign` et tient seul la clé privée : il signe le
// représentant µ reçu (`MessageType: EXTERNAL_MU`, `ML_DSA_SHAKE_256`) par la
// fonction interne de @noble/post-quantum. Ce que l'essai établit : le
// représentant µ calculé par le démon donne une signature que ML-DSA.Verify
// accepte avec le message et le contexte, donc ce qu'un nœud vérifie. Ce
// qu'il n'établit pas : le comportement du service réel d'AWS, jamais joint
// ici.

import { expect } from "chai";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as N from "@noortrace/noyau";
import * as R from "@noortrace/ancrage/registre";
import { chargerClePq, clePubliqueMlDsa65Spki, SignatairePqKms, ErreurCleChaine } from "../paquets/enregistreur/src/cle-chaine.mjs";
import { NoeudFactice, validateursEssai } from "./fixtures/ancrage-registre/noeud-factice.mjs";

const RACINE = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const CONSTANTES = JSON.parse(fs.readFileSync(path.join(RACINE, "spec/vecteurs/ct-4/constantes.json"), "utf8"));
const SERVICE = "https://kms.us-east-1.amazonaws.com";
const ARN = "arn:aws:kms:us-east-1:111122223333:key/9f1c2f0a-0000-4000-8000-000000000001";
const ENTETE_SPKI = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

/** Service KMS factice : `{ url, appels, regler, fermer }`. La clé privée ne quitte pas cette fonction. */
async function kmsFactice() {
  const cles = ml_dsa65.keygen(N.sha256(N.utf8("noortrace/essai/kms-factice/ml-dsa-65")));
  const appels = [];
  const reglage = { keySpec: "ML_DSA_65", alterer: false };
  const serveur = http.createServer((req, res) => {
    const morceaux = [];
    req.on("data", (d) => morceaux.push(d));
    req.on("end", () => {
      const action = String(req.headers["x-amz-target"] ?? "").replace("TrentService.", "");
      const corps = JSON.parse(Buffer.concat(morceaux).toString("utf8"));
      appels.push({ action, corps, autorisation: String(req.headers.authorization ?? "") });
      const rendre = (statut, objet) => {
        res.writeHead(statut, { "content-type": "application/x-amz-json-1.1" });
        res.end(JSON.stringify(objet));
      };
      if (corps.KeyId !== ARN) return rendre(400, { __type: "NotFoundException" });
      if (action === "GetPublicKey") {
        return rendre(200, { KeyId: ARN, KeySpec: reglage.keySpec, KeyUsage: "SIGN_VERIFY", SigningAlgorithms: ["ML_DSA_SHAKE_256"], PublicKey: Buffer.concat([ENTETE_SPKI, cles.publicKey]).toString("base64") });
      }
      if (action === "Sign") {
        const mu = Buffer.from(corps.Message, "base64");
        if (corps.MessageType !== "EXTERNAL_MU" || corps.SigningAlgorithm !== "ML_DSA_SHAKE_256" || mu.length !== 64) return rendre(400, { __type: "ValidationException" });
        const signature = ml_dsa65.internal.sign(Uint8Array.from(mu), cles.secretKey, { externalMu: true });
        if (reglage.alterer) signature[100] ^= 1;
        return rendre(200, { KeyId: ARN, SigningAlgorithm: "ML_DSA_SHAKE_256", Signature: Buffer.from(signature).toString("base64") });
      }
      return rendre(400, { __type: "UnsupportedOperationException" });
    });
  });
  await new Promise((ok) => serveur.listen(0, "127.0.0.1", ok));
  return { url: `http://127.0.0.1:${serveur.address().port}`, appels, reglage, publique: cles.publicKey, fermer: () => new Promise((ok) => serveur.close(ok)) };
}

describe("clé ML-DSA-65 de la clé de chaîne gardée par AWS KMS (pq_key, CT-2 EX-11.19) : service factice local", function () {
  let kms;
  let env;
  const charger = (classe = "B") => chargerClePq({ class: classe, service_url: SERVICE, pq_key: { file: "/run/secrets/pq-arn" } }, { cle: N.utf8(`${ARN}\n`), graine: null, env });

  before(async function () {
    kms = await kmsFactice();
    env = { AWS_ENDPOINT_URL_KMS: kms.url, AWS_ACCESS_KEY_ID: "AKIAESSAI0000000000", AWS_SECRET_ACCESS_KEY: "secret-d-essai", AWS_REGION: "us-east-1" };
  });

  after(async function () {
    await kms.fermer();
  });

  it("clePubliqueMlDsa65Spki : 1 952 octets après l'en-tête de RFC 9881 ; tout autre SubjectPublicKeyInfo est refusé", function () {
    const spki = Buffer.concat([ENTETE_SPKI, kms.publique]);
    expect(Buffer.from(clePubliqueMlDsa65Spki(spki)).equals(Buffer.from(kms.publique))).to.equal(true);
    expect(() => clePubliqueMlDsa65Spki(spki.subarray(0, spki.length - 1))).to.throw(/ML-DSA-65 attendu/);
    const autreOid = Buffer.from(spki);
    autreOid[16] = 0x11; // OID de ML-DSA-44
    expect(() => clePubliqueMlDsa65Spki(autreOid)).to.throw(/ML-DSA-65 attendu/);
  });

  it("classes B et C : la clé est lue du service (GetPublicKey), une signature d'essai est demandée (Sign, EXTERNAL_MU sur 64 octets, ML_DSA_SHAKE_256) et vérifiée ; chaque requête est signée SigV4 ; aucune clé privée n'existe dans le démon", async function () {
    for (const classe of ["B", "C"]) {
      kms.appels.length = 0;
      const pq = await charger(classe);
      expect(pq).to.be.instanceOf(SignatairePqKms);
      expect(pq.garde).to.equal("aws-kms");
      expect(Buffer.from(pq.clePublique()).equals(Buffer.from(kms.publique))).to.equal(true);
      expect(kms.appels.map((a) => a.action)).to.deep.equal(["GetPublicKey", "Sign"]);
      expect(kms.appels[1].corps).to.include({ KeyId: ARN, MessageType: "EXTERNAL_MU", SigningAlgorithm: "ML_DSA_SHAKE_256" });
      expect(Buffer.from(kms.appels[1].corps.Message, "base64").length).to.equal(64);
      for (const a of kms.appels) expect(a.autorisation).to.match(/^AWS4-HMAC-SHA256 Credential=AKIAESSAI0000000000\/\d{8}\/us-east-1\/kms\/aws4_request/);
      expect(JSON.stringify(pq)).to.equal('{"garde":"aws-kms"}');
      expect(pq.localisation()).to.deep.equal({ service: "aws-kms", key_arn: ARN, region: "us-east-1" });
    }
  });

  it("signer(message, contexte) : la signature rendue par le service sur µ est celle que ML-DSA.Verify accepte avec le message et le contexte, et refuse sous un autre contexte ou un autre message", async function () {
    const pq = await charger();
    const message = N.sha256(N.utf8("message d'essai"));
    for (const contexte of [new Uint8Array(0), R.CONTEXTE_ENVELOPPE_PQ]) {
      const signature = await pq.signer(message, contexte);
      expect(signature.length).to.equal(3309);
      expect(ml_dsa65.verify(signature, message, kms.publique, contexte.length ? { context: contexte } : {})).to.equal(true);
      expect(ml_dsa65.verify(signature, message, kms.publique, { context: N.utf8("autre") })).to.equal(false);
      expect(ml_dsa65.verify(signature, N.sha256(N.utf8("autre message")), kms.publique, contexte.length ? { context: contexte } : {})).to.equal(false);
    }
  });

  it("refus au démarrage (cle_chaine) : clé du service d'une autre spécification ; signature d'essai qui ne se vérifie pas ; ARN inconnu du service", async function () {
    const rejet = async (promesse, motif) => {
      let e = null;
      try {
        await promesse;
      } catch (x) {
        e = x;
      }
      expect(e, "rejet attendu").to.be.instanceOf(ErreurCleChaine);
      expect(e.raison).to.equal("cle_chaine");
      expect(e.message).to.match(motif);
    };
    kms.reglage.keySpec = "ML_DSA_44";
    await rejet(charger(), /ML_DSA_65 attendue/);
    kms.reglage.keySpec = "ML_DSA_65";
    kms.reglage.alterer = true;
    await rejet(charger(), /signature ML-DSA-65 d'essai ne se vérifie pas/);
    kms.reglage.alterer = false;
    await rejet(chargerClePq({ class: "B", service_url: SERVICE, pq_key: { file: "/x" } }, { cle: N.utf8("arn:aws:kms:us-east-1:111122223333:key/inconnue"), graine: null, env }), /statut 400/);
  });

  it("de bout en bout sur le nœud factice : la clé de chaîne dont la clé ML-DSA-65 est au service se lie au registre puis ancre sous enveloppe ; le nœud vérifie les deux signatures avec la clé publique du service", async function () {
    const POINTS = ["http://127.0.0.1:8645", "http://127.0.0.1:8646"];
    const CONTRATS = { attestation_registry: CONSTANTES.contracts.attestation_registry, period_registry: CONSTANTES.contracts.period_registry, recorder_registry: CONSTANTES.contracts.recorder_registry };
    const noeud = new NoeudFactice({ validateurs: validateursEssai(CONSTANTES), points: POINTS, contrats: CONTRATS });
    noeud.pqExige = true;
    const cle = new R.SignataireChaineFichier(N.sha256(N.utf8("noortrace/ancrage/test/cle-chaine-01")));
    noeud.approvisionner(cle.adresse(), 4719000000n);
    noeud.inscrire({ orgId: CONSTANTES.organisation.org_id, chainKey: cle.adresse(), ed25519PubKey: CONSTANTES.recorders[0].public_key, journalId: CONSTANTES.journal.journal_id });
    const pq = await charger();
    const repertoire = fs.mkdtempSync(path.join(os.tmpdir(), "ancrage-registre-envoyeur-"));
    try {
      let monotone = 0;
      const envoyeur = new R.Envoyeur({
        rpc: new R.ClientRpc({ points: POINTS, transport: noeud.transport(), identifiants: { [POINTS[0]]: "v1", [POINTS[1]]: "v2" } }), repertoireEnvois: repertoire,
        instance: { evmChainId: 2124, bftChainId: "noortrace-2124-dev", contrats: CONTRATS, fees: { gas_limit: 3000000, gas_limit_max: 16777216 }, jeux: { validators: validateursEssai(CONSTANTES).validators, source: "jeu d'essai" } },
        horloge: { murale: () => Date.UTC(2026, 11, 28, 12, 0, 0) + monotone, monotone: () => monotone }, attendre: async (ms) => { monotone += ms; }, delais: { recuMs: 2000, sondageMs: 500 },
        signatairePq: (adresse) => (adresse === cle.adresse().toLowerCase() ? pq : null),
      });
      kms.appels.length = 0;
      const r = await envoyeur.ancrer({ orgId: CONSTANTES.organisation.org_id, journalId: "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b", objet: "0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff", docType: R.DOC_TYPE_POINT_DE_CONTROLE, cle, clePublique: CONSTANTES.recorders[0].public_key });
      expect(r.type, JSON.stringify(r)).to.equal("inclusion_registre");
      expect(Buffer.from(noeud.clesPq.get(cle.adresse().toLowerCase())).equals(Buffer.from(kms.publique))).to.equal(true);
      expect([...new Set(noeud.soumis)].map((s) => s.slice(0, 4))).to.deep.equal(["0x4e", "0x4e"]);
      // Le service a signé la liaison (sans contexte), l'enveloppe de la liaison et celle de l'ancre.
      expect(kms.appels.map((a) => a.action)).to.deep.equal(["Sign", "Sign", "Sign"]);
    } finally {
      fs.rmSync(repertoire, { recursive: true, force: true });
    }
  });
});

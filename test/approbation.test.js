import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { network } from "hardhat";
import { HDNodeWallet, Signature, getBytes, hashMessage, keccak256, toUtf8Bytes } from "ethers";
import { PROJECT_ROOT } from "../scripts/lib/noortrace.mjs";
import * as J from "../scripts/lib/journal.mjs";
import * as C from "../scripts/lib/capture.mjs";
import * as A from "../scripts/lib/approbation.mjs";
import { spawnSync } from "node:child_process";
import { ENTREES_GENEREES, ENTREES_TOLEREES, FICHIERS_SCHEMAS_CONSOLE, genererCt3, POLITIQUE_ASSUREUR } from "../scripts/vecteurs/generer-ct3.mjs";

// L'IMPLÉMENTATION DE RÉFÉRENCE DE CT-3 (spec/CT-3-approbations.md) :
// scripts/lib/approbation.mjs. Les tests rejouent chaque famille de vecteurs
// de spec/vecteurs/ct-3 (politiques, évaluation, candidats, épreuve
// d'acceptation, traces de tickets, remises, normalisation), confrontent les
// exemples et les valeurs citées par la spécification (exemples annotés
// <!-- schema: … -->, table de 6.7, liste de 4.12, constantes de A.2, source
// de 8.4, remise de 12.5, mesure d'EX-9.7, texte d'EX-11.8), vérifient la
// reprise d'un service depuis son état persisté (TK-12), lisent un vrai
// CuratorSet sur le réseau Hardhat en mémoire (section 8), et exigent la
// génération déterministe (EX-A.1). La matrice de couverture en fin de
// fichier rattache chaque règle EX- de CT-3 à ses tests, ou dit pourquoi elle
// n'est pas testable par cette implémentation.

const SPEC = path.join(PROJECT_ROOT, "spec");
const CT3 = path.join(SPEC, "vecteurs", "ct-3");
const MD = fs.readFileSync(path.join(SPEC, "CT-3-approbations.md"), "utf8");
const SCHEMAS = A.registreSchemas(A.FICHIERS_SCHEMAS.map((f) => JSON.parse(fs.readFileSync(path.join(SPEC, "schemas", f), "utf8"))));
/** Les six schémas, pour les exemples de la révision 0.3 (console-approbation, annuaire-approbateurs, console-service). */
const SCHEMAS_CONSOLE = J.registreSchemas(FICHIERS_SCHEMAS_CONSOLE.map((f) => JSON.parse(fs.readFileSync(path.join(SPEC, "schemas", f), "utf8"))));
// JSON.parse et non l'analyseur strict : politiques-invalides/substitut-isole.json porte un substitut isolé (AP-4).
const lire = (...p) => JSON.parse(fs.readFileSync(path.join(CT3, ...p), "utf8"));
const fichiers = (...p) => fs.readdirSync(path.join(CT3, ...p)).filter((f) => f.endsWith(".json")).sort();
const tmp = (prefixe) => fs.mkdtempSync(path.join(os.tmpdir(), prefixe));
/** Ordre des pointeurs d'EX-4.2 : unités UTF-16 comparées une à une, comme Array.prototype.sort (et non localeCompare). */
const avant = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const CONSTANTES = lire("constantes.json");
const COMPTE = Object.fromEntries(CONSTANTES.accounts.map((c) => [c.index, HDNodeWallet.fromPhrase(CONSTANTES.mnemonic, undefined, c.derivation_path)]));
const ADR = (i) => CONSTANTES.accounts[i - 1].address;
const E = CONSTANTES.expire_after_ms;
const ORG_ID = CONSTANTES.organization.org_id;
const JOURNAL_ID = CONSTANTES.journal.journal_id;
const V1 = CONSTANTES.policy_versions[0];
const T = (hms) => `2026-11-12T${hms}Z`;
/** Paramètres par défaut des traces (A.6) et l'épinglage d'une version chargée sous eux (révision 0.5) : empreinte synthétique, condensé de l'approval de trace. */
const PARAMETRES_TRACE = { expire_after_ms: E, approver_set: { source: "registre", chain_id: 2124, registry: CONSTANTES.registry, set: CONSTANTES.sets["1"], members: null, threshold: null }, separation: { self_approval: "interdite", identities: [{ launched_by: "u.martin@assureur-demo.example", addresses: [ADR(3)] }] } };
const APPROVAL_SHA = A.condenseApproval(A.approvalTrace(PARAMETRES_TRACE));
const EPINGLAGE = (v) => ({ policy_version: v, policy_sha256: A.empreinteSynthetique(v), approval_sha256: APPROVAL_SHA });
/** Ce que le noyau détient pour une version dont le charger a réussi (contexte de politique, CT-2 EX-7.16). */
const DETENUE = (v) => ({ policy_sha256: A.empreinteSynthetique(v), approval_sha256: APPROVAL_SHA });

/** Une requête evaluer minimale pour les tests unitaires. */
function demande(outil, args, { demandeur = "u.martin@assureur-demo.example", version = V1, run = "run-test" } = {}) {
  return { tool_announced: outil, tool_original: outil, server_alias: "test", arguments: args, class: "ecriture", delegation: { launched_by: demandeur, on_behalf_of: null, scope: "test", run_id: run }, intent: null, code: { model: null, prompt_version: null, policy_version: version, recorder: "0.1.0" }, context: [] };
}
const politique = (rules, defaut = { name: "defaut : revue", description: null, level: "revue", decision: null, contest_ms: 0 }) => ({ version: 0, default: defaut, rules, approver_set: { source: "registre", chain_id: 2124, registry: CONSTANTES.registry, set: CONSTANTES.sets["1"], members: null, threshold: null }, separation: { self_approval: "interdite", identities: [] } });
const regle = (name, tools, when, level = "automatique", decision = level === "automatique" ? "refuse" : null, extra = {}) => ({ name, description: null, tools, when, level, decision, window: null, contest_ms: level === "automatique" ? null : 0, ...extra });

// ---------------------------------------------------------------------------
// Récupération secp256k1 indépendante (arithmétique BigInt), pour les formes
// non canoniques qu'ethers refuse de recouvrer (EX-9.3, annexe A.8).
// ---------------------------------------------------------------------------
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (a, m) => ((a % m) + m) % m;
const puissance = (b, e, m) => {
  let r = 1n;
  b = mod(b, m);
  for (; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
  return r;
};
const inverse = (a, m) => puissance(a, m - 2n, m);
function ajouter(p, q) {
  if (p === null) return q;
  if (q === null) return p;
  if (p[0] === q[0] && mod(p[1] + q[1], P) === 0n) return null;
  const l = p[0] === q[0] ? mod(3n * p[0] * p[0] * inverse(2n * p[1], P), P) : mod((q[1] - p[1]) * inverse(q[0] - p[0], P), P);
  const x = mod(l * l - p[0] - q[0], P);
  return [x, mod(l * (p[0] - x) - p[1], P)];
}
function multiplier(k, p) {
  let r = null;
  for (let q = p; k > 0n; k >>= 1n, q = ajouter(q, q)) if (k & 1n) r = ajouter(r, q);
  return r;
}
/** Adresse recouvrée de (r, s, v) sur le condensé `m`, sans exiger s bas ; v ∈ {0, 1, 27, 28}. */
function recouvrer(m, sig) {
  const r = BigInt("0x" + sig.slice(2, 66));
  const s = BigInt("0x" + sig.slice(66, 130));
  const v = parseInt(sig.slice(130, 132), 16) % 27;
  const y0 = puissance(r * r * r + 7n, (P + 1n) / 4n, P);
  const R = [r, (y0 & 1n) === BigInt(v) ? y0 : P - y0];
  const e = BigInt(m);
  const Q = multiplier(inverse(r, N), ajouter(multiplier(s, R), multiplier(mod(-e, N), G)));
  const pub = Buffer.concat([Buffer.from(Q[0].toString(16).padStart(64, "0"), "hex"), Buffer.from(Q[1].toString(16).padStart(64, "0"), "hex")]);
  return "0x" + keccak256(pub).slice(26);
}

// ---------------------------------------------------------------------------
describe("CT-3 : schémas et exemples de la spécification", function () {
  it("chaque exemple JSON annoté <!-- schema: … --> de CT-3 est conforme à son schéma ou à son $defs", function () {
    const exemples = [...MD.matchAll(/<!-- schema: ([a-z-]+)(?:\/([a-z_]+))? -->\n```json\n([\s\S]*?)\n```/g)];
    expect(exemples.length).to.be.at.least(19);
    // Les trois schémas de la révision 0.3 emploient le même sous-ensemble de JSON Schema que le validateur du dépôt.
    for (const f of ["console-approbation-v0", "annuaire-approbateurs-v0", "console-service-v0"]) expect(J.motsClesHorsSousEnsemble(JSON.parse(fs.readFileSync(path.join(SPEC, "schemas", `${f}.schema.json`), "utf8"))), f).to.deep.equal([]);
    for (const [, nom, def, texte] of exemples) {
      const valeur = JSON.parse(texte);
      expect(["politique-approbation", "ticket", "console-approbation", "annuaire-approbateurs", "console-service"], nom).to.include(nom);
      const erreurs =
        nom === "politique-approbation"
          ? A.erreursSchema(valeur, SCHEMAS)
          : nom === "ticket"
            ? A.erreursSchema(valeur, SCHEMAS, def)
            : J.validerSchema(valeur, SCHEMAS_CONSOLE[`https://noortrace.example/schemas/v0/${nom}.schema.json`], { registre: SCHEMAS_CONSOLE, fragment: def ? `#/$defs/${def}` : "" });
      expect(erreurs, `${nom}/${def ?? ""}`).to.deep.equal([]);
    }
  });

  it("révision 0.5 : chaque exemple JSON annoté <!-- exemple: … --> (configuration du service, notification, rapport de validation, configuration du serveur de console, fichier des comptes) est conforme à configuration-approbation-v0 ou configuration-console-v0 (EX-10.12, EX-10.13, EX-13.40, EX-13.47) ; révision 0.6 : second rapport de validation, refus au démarrage (EX-10.14)", function () {
    const nouveaux = ["configuration-approbation-v0", "configuration-console-v0"];
    for (const f of nouveaux) expect(J.motsClesHorsSousEnsemble(JSON.parse(fs.readFileSync(path.join(SPEC, "schemas", `${f}.schema.json`), "utf8"))), f).to.deep.equal([]);
    const registre = J.registreSchemas([...FICHIERS_SCHEMAS_CONSOLE, ...nouveaux.map((f) => `${f}.schema.json`)].map((f) => JSON.parse(fs.readFileSync(path.join(SPEC, "schemas", f), "utf8"))));
    const exemples = [...MD.matchAll(/<!-- exemple: ([a-z-]+)(?:\/([a-z_]+))? -->\n```json\n([\s\S]*?)\n```/g)];
    // Deux rapports de validation : celui d'EX-10.12 (valider-configuration) et, depuis la révision 0.6, la ligne de refus au démarrage d'EX-10.14.
    expect(exemples.map(([, nom, def]) => `${nom}/${def ?? ""}`).sort()).to.deep.equal(["configuration-approbation/", "configuration-approbation/notification", "configuration-approbation/rapport_validation", "configuration-approbation/rapport_validation", "configuration-console/", "configuration-console/fichier_comptes"]);
    for (const [, nom, def, texte] of exemples) {
      const erreurs = J.validerSchema(JSON.parse(texte), registre[`https://noortrace.example/schemas/v0/${nom}.schema.json`], { registre, fragment: def ? `#/$defs/${def}` : "" });
      expect(erreurs, `${nom}/${def ?? ""}`).to.deep.equal([]);
    }
  });

  it("4.3 : l'exemple complet est politiques/assureur.json, valide en production (EX-4.2)", function () {
    const exemple = JSON.parse(/<!-- schema: politique-approbation -->\n```json\n([\s\S]*?)\n```/.exec(MD)[1]);
    expect(exemple).to.deep.equal(lire("politiques", "assureur.json"));
    expect(exemple).to.deep.equal(POLITIQUE_ASSUREUR);
    expect(A.erreursPolitique(exemple, { schemas: SCHEMAS, environment: "production", expire_after_ms: E })).to.deep.equal([]);
  });

  it("6.7 : chaque ligne de la table est l'attendu du cas correspondant de evaluation/assureur.json", function () {
    const section = MD.split("### 6.7 Cas limites")[1].split("### 6.8")[0];
    const lignes = section.split("\n").filter((l) => l.startsWith("| `") || l.startsWith("| idem") || l.startsWith("| `amount`"));
    const ids = ["lecture-inconditionnelle", "paiement-7400", "beneficiaire-hors-liste", "paiement-800", "paiement-2500-sans-fenetre", "paiement-2500-fenetre-ouverte", "paiement-2500-autre-beneficiaire", "paiement-5000-borne", "paiement-5000-dix-huit-decimales", "paiement-nombre-entier", "paiement-nombre-non-entier", "paiement-hors-grammaire", "paiement-montant-absent", "paiement-devise-absente", "paiement-devise-minuscules", "paiement-iban-absent-fenetre", ["paiement-zero", "paiement-moins-zero"], "courriel-assure", ["courriel-garage", "courriel-sans-role"], "outil-sans-regle", "outil-casse", "suppression"];
    expect(lignes.length).to.equal(ids.length);
    const cas = Object.fromEntries(lire("evaluation", "assureur.json").cases.map((c) => [c.id, c]));
    lignes.forEach((l, i) => {
      const cellules = l.split(" | ");
      const decision = cellules.at(-2).replace(/`/g, "").trim();
      const rule = cellules.at(-1).replace(/`/g, "").replace(/\|$/, "").trim();
      for (const id of [ids[i]].flat()) {
        expect(cas[id].expected.decision, `${id} (ligne ${i + 1})`).to.equal(decision);
        expect(cas[id].expected.rule, `${id} (ligne ${i + 1})`).to.equal(rule);
      }
    });
  });

  it("4.12 : la liste de l'exemple est celle de candidats/assureur.json", function () {
    const texte = /la liste est ((?:`[^`]+`(?:,\s*)?)+)\./.exec(MD)[1];
    const attendus = [...texte.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    expect(lire("candidats", "assureur.json").cases.find((c) => c.id === "exemple-4-12").approval_candidates).to.deep.equal(attendus);
  });

  it("A.2 et 8.4 : constantes, comptes et source d'exemple recalculés", function () {
    const sha = (s) => J.sha256(Buffer.from(s, "utf8"));
    expect(CONSTANTES.organization.org_id).to.equal(keccak256(toUtf8Bytes("assureur-demo")));
    expect(CONSTANTES.journal.journal_id).to.equal(keccak256(toUtf8Bytes("journal-approbations")));
    expect(MD).to.include(CONSTANTES.organization.org_id).and.to.include(CONSTANTES.journal.journal_id);
    expect(CONSTANTES.registry).to.equal(sha("noortrace/vecteurs/ct3/registre").slice(0, 42));
    expect(CONSTANTES.sets["1"]).to.equal(sha("noortrace/vecteurs/ct3/jeu/1").slice(0, 42));
    for (const c of CONSTANTES.accounts) {
      expect(HDNodeWallet.fromPhrase(CONSTANTES.mnemonic, undefined, c.derivation_path).address.toLowerCase()).to.equal(c.address);
      expect(MD, `compte ${c.index}`).to.include(c.address);
    }
    const exemple = /```text\n(CuratorSet c=2124 [^\n]+)\n```/.exec(MD)[1];
    const jeu = { chain_id: 2124, registry: CONSTANTES.registry, set: CONSTANTES.sets["1"], height: 1200, block_hash: sha("noortrace/vecteurs/ct3/bloc/1200"), threshold: { required: 2, size: 3 }, members: [] };
    expect(A.sourceJeu(jeu, { hauteurConfirmation: 1214, blocConfirmation: sha("noortrace/vecteurs/ct3/bloc/1214") })).to.equal(exemple);
    expect(exemple).to.match(A.RE_SOURCE_REGISTRE);
  });

  it("12.5 : la remise d'exemple est decisions/valides/ct1-apr-2201.json ; avec at, l'approval de CT-1 seq 6 clé pour clé (EX-A.8)", function () {
    const exemple = JSON.parse(/<!-- schema: ticket\/remise -->\n```json\n([\s\S]*?)\n```/.exec(MD)[1]);
    const cas = lire("decisions", "valides", "ct1-apr-2201.json");
    expect(cas.remise).to.deep.equal(exemple);
    const seq6 = JSON.parse(fs.readFileSync(path.join(SPEC, "vecteurs", "ct-1", "journal-valide", "evenements.json"), "utf8")).find((e) => e.seq === 6);
    const scelle = A.approvalScelle(exemple.approval, seq6.approval.at);
    expect(JSON.stringify(scelle)).to.equal(JSON.stringify(seq6.approval));
    expect(A.verifierRemise(exemple, cas.context, { schemas: SCHEMAS }).result).to.equal("scelle");
  });

  it("A.4 : l'exemple d'attendu des politiques invalides est un cas de politiques-invalides/attendu.json", function () {
    const exemple = JSON.parse(/<!-- schema: ticket\/attendu_politiques_invalides -->\n```json\n([\s\S]*?)\n```/.exec(MD)[1]);
    const attendu = lire("politiques-invalides", "attendu.json");
    for (const c of exemple.cases) expect(attendu.cases.find((x) => x.file === c.file)).to.deep.equal(c);
  });

  it("EX-9.7 : la mesure de la spécification sur D_A de CT-1 §6.4 (condensés EIP-191 des octets et de la chaîne « 0x… »)", function () {
    const Aex = { decision: "approuve", journal_id: "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b", org_id: ORG_ID, request_hash: "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0", ticket: "apr-1192" };
    const D = J.condenseApprobation(Aex);
    const octets = hashMessage(getBytes(D));
    const chaine = hashMessage(D);
    expect(octets).to.equal(J.condenseEIP191Approbation(Aex));
    const [o1, o2, c1, c2] = /donne `(0x[0-9a-f]+)…([0-9a-f]+)` en octets et `(0x[0-9a-f]+)…([0-9a-f]+)`/.exec(MD).slice(1, 5);
    expect(octets.startsWith(o1) && octets.endsWith(o2), octets).to.equal(true);
    expect(chaine.startsWith(c1) && chaine.endsWith(c2), chaine).to.equal(true);
  });

  it("EX-11.8 : le résultat d'un refus sans ticket est exactement le texte de la spécification, _meta serverInfo compris (CT-2 EX-4.4)", function () {
    const attendu = /l'ère moderne, `([^`]+)`/.exec(MD)[1];
    const refus = { rule: "x", decision: "refuse", ticket: null, ticket_state: null, approval: null, approver_set: null, ...EPINGLAGE(V1) };
    const POL = { versions: { [V1]: DETENUE(V1) }, versionRequete: V1, versionRetenue: null };
    const r = A.actionMandataire(refus, { politique: POL });
    expect(JSON.stringify(r.result)).to.equal(attendu);
    expect(JSON.parse(attendu)._meta["io.modelcontextprotocol/serverInfo"]).to.deep.equal(C.IDENTITE_ENREGISTREUR);
    const herite = A.actionMandataire(refus, { hoteModerne: false, politique: POL });
    const { resultType, ...sansResultType } = JSON.parse(attendu);
    expect(resultType).to.equal("complete");
    expect(JSON.stringify(herite.result)).to.equal(JSON.stringify(sansResultType));
    expect(A.actionMandataire(refus, { recorder: "0.2.0", politique: POL }).result._meta["io.modelcontextprotocol/serverInfo"]).to.deep.equal({ name: "noortrace-enregistreur", version: "0.2.0" });
    // Le même objet que le premier exemple d'EX-4.49 de CT-2, et aucun structuredContent.
    const ct2 = fs.readFileSync(path.join(SPEC, "CT-2-enregistreur.md"), "utf8");
    const ex449 = ct2.slice(ct2.indexOf("**EX-4.49**"), ct2.indexOf("**EX-4.50**"));
    const objets = [...ex449.matchAll(/```text\n(\{[^\n]+\})\n```/g)].map((m) => m[1]);
    expect(objets).to.have.length(2);
    expect(JSON.stringify(r.result)).to.equal(objets[0]);
    expect(JSON.stringify(A.resultatRefusPolitique())).to.equal(objets[0]);
    expect(r.result).to.not.have.property("structuredContent");
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : validation de la politique (EX-4.2, EX-8.2, AP-1 à AP-4)", function () {
  it("politiques-invalides : chaque document donne exactement la liste complète attendue, triée", function () {
    const attendu = lire("politiques-invalides", "attendu.json");
    expect(A.erreursSchema(attendu, SCHEMAS, "attendu_politiques_invalides")).to.deep.equal([]);
    expect(fichiers("politiques-invalides").filter((f) => f !== "attendu.json")).to.deep.equal(attendu.cases.map((c) => c.file).sort());
    for (const c of attendu.cases) {
      const r = A.erreursPolitique(lire("politiques-invalides", c.file), { schemas: SCHEMAS, environment: c.environment, expire_after_ms: c.expire_after_ms });
      expect(r, c.file).to.deep.equal(c.errors);
      const tries = [...r].sort((a, b) => avant(a.pointer ?? "", b.pointer ?? "") || avant(a.code, b.code));
      expect(r.map((e) => e.pointer)).to.deep.equal(tries.map((e) => e.pointer));
      // EX-4.2 : une non-conformité au schéma donne exactement l'entrée schema, et rien d'autre.
      if (r.some((e) => e.code === "schema")) expect(r.map((e) => e.code), c.file).to.deep.equal(["schema"]);
    }
    // Pointeurs d'indice à deux chiffres : /rules/10/name avant /rules/2/name (ordre des unités UTF-16).
    expect(attendu.cases.find((c) => c.file === "ordre-des-pointeurs.json").errors.map((e) => e.pointer)).to.deep.equal(["/rules/10/name", "/rules/2/name"]);
    for (const id of ["AP-1", "AP-2", "AP-3", "AP-4"]) expect(attendu.cases.some((c) => c.checks.includes(id)), id).to.equal(true);
    for (const code of A.CODES_ERREUR_POLITIQUE) expect(attendu.cases.some((c) => c.errors.some((e) => e.code === code)), code).to.equal(true);
  });

  it("politiques/ : chaque politique valide passe, schéma et règles d'EX-4.2 ; substitut isolé lu tel quel", function () {
    for (const f of fichiers("politiques")) expect(A.erreursPolitique(lire("politiques", f), { schemas: SCHEMAS, environment: "developpement", expire_after_ms: E }), f).to.deep.equal([]);
    const texte = fs.readFileSync(path.join(CT3, "politiques-invalides", "substitut-isole.json"), "utf8");
    expect(texte).to.include("\\ud800");
    expect(() => J.analyserJSONStrict(texte)).to.throw();
  });

  it("bornes d'EX-4.2 : 32 jetons, 8 niveaux, 64 prédicats, contest_ms = E − 1 admis ; un de plus refusé", function () {
    const ok = lire("politiques", "bornes.json");
    expect(A.erreursPolitique(ok, { schemas: SCHEMAS, environment: "developpement", expire_after_ms: 3600000 })).to.deep.equal([]);
    expect(A.erreursPolitique(ok, { schemas: SCHEMAS, environment: "developpement", expire_after_ms: 3599999 }).map((e) => e.code)).to.deep.equal(["contest_ms_trop_long", "contest_ms_trop_long"]);
    expect(A.jetonsPointeur(ok.rules[0].when.path)).to.have.length(32);
    expect(A.profondeurCondition(ok.rules[1].when)).to.equal(8);
    expect(A.predicatsCondition(ok.rules[2].when)).to.have.length(64);
  });

  it("EX-4.2 : un document refusé n'est jamais appliqué ; charger rend politique_invalide avec toutes les erreurs (EX-12.5)", function () {
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, parametres: { expire_after_ms: E, approver_set: POLITIQUE_ASSUREUR.approver_set, separation: POLITIQUE_ASSUREUR.separation }, schemas: SCHEMAS });
    const doc = lire("politiques-invalides", "erreurs-multiples.json");
    // Le message porte l'empreinte déclarée (12.2) : un charger complet sans elle est mal formé (requete_invalide, EX-7.8), avant toute validation du document.
    const r = s.traiter({ kind: "charger", at: T("08:00:00.000"), data: { policy_version: "v-invalide", policy_sha256: "0x" + "ab".repeat(32), environment: "production", approval: { rules: doc, mode: "erreur", hold_timeout_ms: 50000, expire_after_ms: E, timeout_ms: 2000 }, tools: [] } });
    expect(r.accepted).to.equal(false);
    expect(r.reason).to.equal("politique_invalide");
    expect(s.traiter({ kind: "charger", at: T("08:00:00.000"), data: { policy_version: "v-invalide", environment: "production", approval: { rules: doc, mode: "erreur", hold_timeout_ms: 50000, expire_after_ms: E, timeout_ms: 2000 }, tools: [] } }).reason).to.equal("requete_invalide");
    expect(r.errors).to.have.length(5);
    expect(s.version("v-invalide")).to.equal(undefined);
    expect(s.vigueur).to.equal(V1);
    const ok = s.traiter({ kind: "charger", at: T("08:00:01.000"), data: { policy_version: "v-ok", environment: "production", policy_sha256: "0x" + "ab".repeat(32), approval: { rules: POLITIQUE_ASSUREUR, mode: "erreur", hold_timeout_ms: 50000, expire_after_ms: E, timeout_ms: 2000 }, tools: ["crm.claims.delete", "crm.claims.get", "documents.search", "mail.send", "sap.payments.create", "sap.payments.list"].map((t) => ({ tool_announced: t })) } });
    // 12.2 (révision 0.5) : la réponse reporte approval_sha256, calculé par le service sur le membre approval reçu (sans service).
    expect(ok.response).to.deep.equal({ policy_version: "v-ok", policy_sha256: "0x" + "ab".repeat(32), approval_sha256: A.condenseApproval({ rules: POLITIQUE_ASSUREUR, mode: "erreur", hold_timeout_ms: 50000, expire_after_ms: E, timeout_ms: 2000 }), approval_candidates: ["crm.claims.delete", "mail.send", "sap.payments.create", "sap.payments.list"] });
  });

  it("EX-4.14 : avertissements sans refus (sélecteur sans outil, pointeur rédigé, fenêtre large, liste d'exclusion, demandeur sans identité)", function () {
    const av = A.avertissementsPolitique(POLITIQUE_ASSUREUR, { outils: ["crm.claims.get", "sap.payments.create"], cheminsRediges: ["/arguments/beneficiary_iban"], demandeurs: ["u.martin@assureur-demo.example", "agent-nuit"] });
    expect(av.some((x) => x.includes("documents.search"))).to.equal(true);
    expect(av.some((x) => x.includes("/arguments/beneficiary_iban"))).to.equal(true);
    expect(av.filter((x) => x.startsWith("/separation/identities"))).to.deep.equal(["/separation/identities : aucune entrée pour le demandeur agent-nuit ; la séparation des tâches n'est pas vérifiable pour lui (EX-10.5)"]);
    expect(A.erreursPolitique(POLITIQUE_ASSUREUR, { schemas: SCHEMAS, environment: "developpement", expire_after_ms: E })).to.deep.equal([]);
    // Fenêtre à plusieurs outils, sans same_arguments ni condition ; refus automatique par liste d'exclusion.
    const fenetre = regle("large", ["pay__*"], null, "fenetre", null, { contest_ms: 0, window: { duration_ms: 60000, max_calls: 2, same_arguments: [] } });
    const exclusion = regle("exclusion", ["pay__virement"], { path: "/arguments/iban", op: "dans", value: ["CH00"] });
    const P = politique([fenetre, exclusion]);
    expect(A.erreursPolitique(P, { schemas: SCHEMAS, environment: "developpement", expire_after_ms: E })).to.deep.equal([]);
    const av2 = A.avertissementsPolitique(P);
    for (const debut of ["/rules/0/tools : règle fenetre à plusieurs outils", "/rules/0/window/same_arguments : vide", "/rules/0/when : nulle", "/rules/1/when : liste d'exclusion (dans)"]) expect(av2.some((x) => x.startsWith(debut)), debut).to.equal(true);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : évaluation (sections 4 à 6, AP-5 à AP-17)", function () {
  const fichiersEvaluation = fichiers("evaluation");

  it("evaluation/ : chaque cas rend exactement rule, decision, opening et l'état des fenêtres attendus", function () {
    let n = 0;
    for (const f of fichiersEvaluation) {
      const doc = lire("evaluation", f);
      expect(A.erreursSchema(doc, SCHEMAS, "fichier_evaluation"), f).to.deep.equal([]);
      const P = lire(doc.policy);
      for (const c of doc.cases) {
        const r = A.evaluer(P, c.request, { fenetres: c.windows, t: c.t, policy_version: doc.policy_version });
        expect({ rule: r.rule, decision: r.decision, contest_ms: r.contest_ms, opening: r.opening, windows: r.fenetres }, `${f}/${c.id}`).to.deep.equal(c.expected);
        n += 1;
      }
    }
    expect(n).to.be.at.least(150);
  });

  it("chaque vérification AP-5 à AP-17 a au moins un cas", function () {
    const vues = new Set();
    for (const f of fichiersEvaluation) for (const c of lire("evaluation", f).cases) c.checks.forEach((x) => vues.add(x));
    for (const f of fichiers("candidats")) for (const c of lire("candidats", f).cases) c.checks.forEach((x) => vues.add(x));
    for (let i = 5; i <= 17; i++) expect(vues.has(`AP-${i}`), `AP-${i}`).to.equal(true);
  });

  it("EX-4.4 : pointeurs RFC 6901 (exemples de la RFC, ~01, indices, -, zéro de tête, neuf chiffres)", function () {
    const R = { arguments: { foo: ["bar", "baz"], "": 0, "a/b": 1, "c%d": 2, "e^f": 3, "g|h": 4, "i\\j": 5, 'k"l': 6, " ": 7, "m~n": 8, "~1": 9, t: Array.from({ length: 12 }, (_, i) => i) } };
    const v = (p) => A.resoudre(R, p);
    expect(v("/arguments/foo")).to.deep.equal({ resolu: true, valeur: ["bar", "baz"] });
    expect(v("/arguments/foo/0").valeur).to.equal("bar");
    for (const [p, x] of [["/arguments/", 0], ["/arguments/a~1b", 1], ["/arguments/c%d", 2], ["/arguments/e^f", 3], ["/arguments/g|h", 4], ["/arguments/i\\j", 5], ['/arguments/k"l', 6], ["/arguments/ ", 7], ["/arguments/m~0n", 8], ["/arguments/~01", 9], ["/arguments/t/11", 11]]) expect(v(p), p).to.deep.equal({ resolu: true, valeur: x });
    for (const p of ["/arguments/foo/-", "/arguments/foo/01", "/arguments/foo/2", "/arguments/t/000000011", "/arguments/foo/0/x", "/arguments/absent", "/arguments/t/1234567890"]) expect(v(p).resolu, p).to.equal(false);
    expect(A.resoudre({ arguments: { n: null } }, "/arguments/n")).to.deep.equal({ resolu: true, valeur: null });
  });

  it("EX-4.5, EX-4.6 : nombres exacts en entiers de précision arbitraire, sans flottant", function () {
    const num = (x) => A.valeurNumerique(x);
    expect(num("5000.00")).to.deep.equal({ m: 500000n, e: 2 });
    expect(num("-0.000000000000000001")).to.deep.equal({ m: -1n, e: 18 });
    expect(num(9007199254740991)).to.deep.equal({ m: 9007199254740991n, e: 0 });
    for (const x of [9007199254740992, -9007199254740992, 0.5, 7400.5, "1e3", "0x10", "", " 1", "+1", "01", ".5", "5.", "1,0", "1".repeat(31), "0." + "0".repeat(18) + "1", true, null, {}, []]) expect(num(x), JSON.stringify(x)).to.equal(null);
    const cmp = (a, b) => A.comparerNumeriques(num(a), num(b));
    expect(cmp("5000", "5000.00")).to.equal(0);
    expect(cmp(5000, "5000.000")).to.equal(0);
    expect(cmp("-0", "0.00")).to.equal(0);
    expect(cmp("10.00", "9.00")).to.equal(1);
    expect(cmp("5000.000000000000000001", "5000")).to.equal(1);
    expect(cmp("-1.5", "-1.49")).to.equal(-1);
    expect(cmp("999999999999999999999999999999.999999999999999999", "999999999999999999999999999999.999999999999999998")).to.equal(1);
    expect(0.1 + 0.2 === 0.3).to.equal(false); // le motif de 4.7
    expect(cmp("0.3", "0.30")).to.equal(0);
  });

  it("EX-4.8 : tables de Kleene de all, any, none, exhaustives et indépendantes de l'ordre", function () {
    const V = [A.VRAI, A.FAUX, A.INDETERMINE];
    const rang = { [A.FAUX]: 0, [A.INDETERMINE]: 1, [A.VRAI]: 2 };
    const deRang = [A.FAUX, A.INDETERMINE, A.VRAI];
    for (const a of V) for (const b of V) for (const c of V) {
      const xs = [a, b, c];
      const et = deRang[Math.min(...xs.map((x) => rang[x]))];
      const ou = deRang[Math.max(...xs.map((x) => rang[x]))];
      const non = { [A.VRAI]: A.FAUX, [A.FAUX]: A.VRAI, [A.INDETERMINE]: A.INDETERMINE };
      for (const perm of [[a, b, c], [c, b, a], [b, c, a]]) {
        expect(A.combiner("all", perm)).to.equal(et);
        expect(A.combiner("any", perm)).to.equal(ou);
        expect(A.combiner("none", perm)).to.equal(non[ou]);
      }
    }
  });

  it("EX-4.3 : sélecteurs — nom exact, casse, préfixe p*, * seul, aucun autre joker", function () {
    expect(A.selectionne(["sap__payments.create"], "sap__payments.create")).to.equal(true);
    expect(A.selectionne(["sap__payments.create"], "SAP__payments.create")).to.equal(false);
    expect(A.selectionne(["sap__*"], "sap__payments.list")).to.equal(true);
    expect(A.selectionne(["sap__*"], "sapx__payments.list")).to.equal(false);
    expect(A.selectionne(["*"], "n'importe")).to.equal(true);
    const schema = (tools) => A.erreursSchema(politique([regle("r", tools, null, "automatique", "autorise")]), SCHEMAS).length > 0;
    expect(schema(["sap*create"])).to.equal(true);
    expect(schema(["sap?"])).to.equal(true);
    expect(schema(["sap__*"])).to.equal(false);
  });

  it("EX-4.9, AP-12 : à rang égal, l'ordre des règles désigne la règle retenue (nom, contest_ms, fenêtre), jamais la décision", function () {
    const a = lire("evaluation", "ordre.json").cases;
    const b = lire("evaluation", "ordre-inverse.json").cases;
    expect(a.map((c) => c.id)).to.deep.equal(b.map((c) => c.id));
    a.forEach((c, i) => {
      expect(c.request, c.id).to.deep.equal(b[i].request);
      expect(c.expected.decision, c.id).to.equal(b[i].expected.decision);
      expect(c.expected.rule, c.id).to.not.equal(b[i].expected.rule);
    });
    const revue = (cs) => cs.find((c) => c.id === "revue-meme-rang").expected.contest_ms;
    expect([revue(a), revue(b)]).to.deep.equal([0, 900000]);
  });

  it("EX-4.9, EX-6.6, AP-17 : la décision ne dépend ni de l'ordre des membres, ni des membres hors évaluation (EX-3.5)", function () {
    for (const f of fichiersEvaluation) {
      const doc = lire("evaluation", f);
      const P = lire(doc.policy);
      const Pinverse = JSON.parse(JSON.stringify(P, (k, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).reverse()) : v)));
      for (const c of doc.cases) {
        const d = { ...c.request, arguments: JSON.parse(JSON.stringify(c.request.arguments, (k, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).reverse()) : v))), intent: "autre intention", context: [], class: "lecture", tool_original: "x", delegation: { ...c.request.delegation, run_id: "autre-run", on_behalf_of: "autre" } };
        const r = A.evaluer(Pinverse, d, { fenetres: c.windows, t: c.t, policy_version: doc.policy_version });
        expect({ rule: r.rule, decision: r.decision }, `${f}/${c.id}`).to.deep.equal({ rule: c.expected.rule, decision: c.expected.decision });
      }
    }
  });

  it("EX-6.5 : l'évaluation n'a d'effet que sur la copie des fenêtres qu'elle rend", function () {
    const doc = lire("evaluation", "niveaux.json");
    const c = doc.cases.find((x) => x.id === "fenetre-couverte");
    const avant = JSON.stringify(c.windows);
    const gele = (o) => (o && typeof o === "object" ? Object.freeze(Object.values(o).forEach(gele) ?? o) : o);
    const P = gele(lire(doc.policy));
    const r = A.evaluer(P, gele(JSON.parse(JSON.stringify(c.request))), { fenetres: gele(JSON.parse(avant)), t: c.t, policy_version: V1 });
    expect(r.fenetres[0].remaining).to.equal(c.windows[0].remaining - 1);
    expect(JSON.stringify(c.windows)).to.equal(avant);
  });

  it("EX-6.4 : forme de policy.rule — nom, marque [indetermine], marque [fenetre <ticket> <fin>], longueur", function () {
    for (const f of fichiersEvaluation) for (const c of lire("evaluation", f).cases) {
      const r = c.expected.rule;
      expect(r.length).to.be.at.most(1024);
      const i = r.lastIndexOf(" [");
      if (i === -1) continue;
      expect(r.slice(i), `${f}/${c.id}`).to.match(/^ \[(indetermine|fenetre apr-[0-9a-z]+(-[0-9a-z]+)* [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z)\]$/);
    }
  });

  it("EX-5.8 : seules les valeurs de CT-1 ; contest_ms et opening ne valent que pour a_approuver ; INDETERMINE n'ouvre jamais (EX-6.3)", function () {
    for (const f of fichiersEvaluation) {
      const doc = lire("evaluation", f);
      const P = lire(doc.policy);
      for (const c of doc.cases) {
        const r = A.evaluer(P, c.request, { fenetres: c.windows, t: c.t, policy_version: doc.policy_version });
        expect(["autorise", "a_approuver", "refuse"]).to.include(r.decision);
        if (r.decision !== "a_approuver") expect([r.contest_ms, r.opening], `${f}/${c.id}`).to.deep.equal([null, null]);
        else expect(Number.isInteger(r.contest_ms), `${f}/${c.id}`).to.equal(true);
        if (r.rule.endsWith(" [indetermine]")) expect(r.opening).to.equal(null);
      }
    }
  });

  it("EX-4.13, EX-6.7 : évaluation linéaire, sans expression régulière — une chaîne d'un million de caractères", function () {
    const P = politique([regle("prefixe", ["t"], { all: [{ path: "/arguments/s", op: "commence_par", value: "a".repeat(1024) }, { path: "/arguments/s", op: "finit_par", value: "a".repeat(1023) + "b" }] })]);
    const debut = process.hrtime.bigint();
    const r = A.evaluer(P, demande("t", { s: "a".repeat(1_000_000) }), { t: T("10:00:00.000") });
    expect(r.decision).to.equal("a_approuver");
    expect(Number(process.hrtime.bigint() - debut) / 1e6).to.be.below(2000);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : outils susceptibles d'approbation (EX-4.11, AP-16)", function () {
  it("candidats/ : CANDIDATS(P, L) rend la liste attendue", function () {
    for (const f of fichiers("candidats")) {
      const doc = lire("candidats", f);
      expect(A.erreursSchema(doc, SCHEMAS, "fichier_candidats"), f).to.deep.equal([]);
      for (const c of doc.cases) expect(A.candidats(lire(doc.policy), c.tools), `${f}/${c.id}`).to.deep.equal(c.approval_candidates);
    }
  });

  it("sur-ensemble sûr : tout outil qu'un cas d'évaluation retient ou refuse est candidat", function () {
    for (const f of fichiers("evaluation")) {
      const doc = lire("evaluation", f);
      const P = lire(doc.policy);
      for (const c of doc.cases) if (c.expected.decision !== "autorise" || c.expected.rule.includes(" [fenetre ")) expect(A.candidats(P, [c.request.tool_announced]), `${f}/${c.id}`).to.deep.equal([c.request.tool_announced]);
    }
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : épreuve d'acceptation (annexe A.5, EX-A.4, EX-A.5)", function () {
  const attendu = lire("acceptation-attendu.json");

  it("le répertoire remis aux relecteurs ne contient aucun attendu ; l'attendu est à part et conforme", function () {
    const contenu = fs.readdirSync(path.join(CT3, "acceptation"), { recursive: true }).map(String).sort();
    expect(contenu).to.deep.equal(["cas", ...Array.from({ length: 10 }, (_, i) => `cas/cas-${String(i + 1).padStart(2, "0")}.json`), "consigne.md", "gabarit-reponse.json", "politique.json"].sort());
    for (const f of fichiers("acceptation", "cas")) expect(Object.keys(lire("acceptation", "cas", f))).to.deep.equal(["id", "request"]);
    const gabarit = lire("acceptation", "gabarit-reponse.json");
    expect(Object.keys(gabarit)).to.deep.equal(["role", "reviewer", "answers"]);
    expect(gabarit.answers.every((a) => a.decision === null)).to.equal(true);
    expect(A.erreursSchema(attendu, SCHEMAS, "attendu_acceptation")).to.deep.equal([]);
    const consigne = fs.readFileSync(path.join(CT3, "acceptation", "consigne.md"), "utf8");
    for (const m of ["seul", "approbateur", "auditeur", "developpeur", "n'exécutent aucun code", "égales entre elles"]) expect(consigne).to.include(m);
  });

  it("l'implémentation de référence rend les dix décisions attendues ; EX-A.4 est respectée", function () {
    const P = lire("acceptation", "politique.json");
    expect(A.erreursPolitique(P, { schemas: SCHEMAS, environment: "developpement", expire_after_ms: E })).to.deep.equal([]);
    const reponses = fichiers("acceptation", "cas").map((f) => {
      const c = lire("acceptation", "cas", f);
      const r = A.evaluer(P, c.request, { fenetres: [], t: CONSTANTES.base_instant });
      return { id: c.id, rule: r.rule, decision: r.decision, c };
    });
    expect(reponses.map(({ id, rule, decision }) => ({ id, rule, decision }))).to.deep.equal(attendu.expected);
    for (const d of ["autorise", "a_approuver", "refuse"]) expect(reponses.filter((r) => r.decision === d).length, d).to.be.at.least(2);
    const outils = new Set(P.rules.flatMap((r) => r.tools));
    expect(reponses.some((r) => !outils.has(r.c.request.tool_announced)), "autre outil").to.equal(true);
    expect(reponses.some((r) => !Object.hasOwn(r.c.request.arguments, "currency") || !Object.hasOwn(r.c.request.arguments, "amount")), "argument absent").to.equal(true);
    expect(reponses.some((r) => typeof r.c.request.arguments.currency === "number" || (typeof r.c.request.arguments.amount === "number" && !Number.isInteger(r.c.request.arguments.amount))), "autre type").to.equal(true);
    expect(reponses.some((r) => r.c.request.arguments.amount === "1000"), "égalité à la borne").to.equal(true);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : tickets (section 7, TK-1 à TK-13)", function () {
  this.timeout(120_000);
  const noms = fichiers("tickets");
  const traces = Object.fromEntries(noms.map((f) => [f, lire("tickets", f)]));

  it("les traces de l'annexe A.7 sont présentes, conformes à $defs/trace, et TK-1 à TK-13 sont tous visés", function () {
    const requises = ["approuve-sans-contestation", "refuse-seuil", "expire-sans-vote", "vote-remplace", "contestation-sans-objection", "contestation-objection-levee", "contestation-objection-maintenue", "contestation-refus-anterieur", "contestation-apres-echeance", "separation-auto-approbation", "separation-auto-permise", "seuil-inatteignable", "recusation", "jeu-change-membre-retire", "jeu-reassigne", "jeu-illisible", "jeu-statique", "signature-hors-jeu", "reemission-en-attente", "retrait", "acquittement-temporaire", "deja-decide", "reservation-abandonnee", "plafond", "fenetre-ouvrante", "fenetre-politique-changee", "politique-changee", "jeu-change-pendant-contestation", "recusation-refus-maintenu", "jeu-seuil-abaisse", "ordre-des-raisons-de-vote", "retrait-administrateur", "deja-decide-autre-demande", "acquittements-noyau", "expiration-noyau", "retenir-double-reemission", "consommation-tardive"];
    expect(noms).to.include.members(requises.map((n) => `${n}.json`));
    const vues = new Set();
    for (const [f, t] of Object.entries(traces)) {
      expect(A.erreursSchema(t, SCHEMAS, "trace"), f).to.deep.equal([]);
      expect(`${t.id}.json`).to.equal(f);
      t.checks.forEach((x) => vues.add(x));
    }
    for (let i = 1; i <= 13; i++) expect(vues.has(`TK-${i}`), `TK-${i}`).to.equal(true);
  });

  it("chaque trace rejouée sur un service vide redonne chaque attendu, pas à pas (EX-7.9, EX-A.6)", function () {
    for (const [f, t] of Object.entries(traces)) {
      const { pas } = A.rejouerTrace(t, { schemas: SCHEMAS });
      pas.forEach((r, i) => expect(r, `${f}, pas ${i + 1}`).to.deep.equal(t.steps[i].expected));
    }
  });

  it("TK-12 (EX-7.22, EX-7.23) : reprise depuis l'état persisté après chaque pas, documents ticket-v0 conformes et rejouables", function () {
    const CLES_ETAT = ["org_id", "journal_id", "environment", "parametres", "service", "versions", "vigueur", "compteur", "epoque", "fenetres", "repli", "dernier", "tickets"];
    for (const [f, t] of Object.entries(traces)) {
      for (let k = 0; k < t.steps.length; k++) {
        const { service } = A.rejouerTrace({ ...t, steps: t.steps.slice(0, k + 1) }, { schemas: SCHEMAS });
        const etat = JSON.parse(JSON.stringify(service.instantane()));
        // Rien d'autre que les documents ticket-v0, les fenêtres et la configuration : aucun état interne caché.
        expect(Object.keys(etat), f).to.deep.equal(CLES_ETAT);
        for (const w of etat.fenetres) expect(A.erreursSchema(w, SCHEMAS, "fenetre_ouverte"), f).to.deep.equal([]);
        for (const doc of etat.tickets) {
          expect(J.validerSchema(doc, SCHEMAS[A.ID_SCHEMA_TICKET], { registre: SCHEMAS }), `${f} pas ${k + 1} ${doc.ticket}`).to.deep.equal([]);
          expect(A.ecartsTransitions(doc), `${f} pas ${k + 1} ${doc.ticket}`).to.deep.equal([]);
        }
        const repris = A.ServiceApprobation.restaurer(etat, { schemas: SCHEMAS });
        for (let i = k + 1; i < t.steps.length; i++) expect(repris.traiter(t.steps[i].input), `${f} reprise après le pas ${k + 1}, pas ${i + 1}`).to.deep.include(t.steps[i].expected);
      }
    }
  });

  it("TK-1, EX-7.1, EX-7.2 : identifiants conformes, uniques, attribués dans l'ordre des réservations ; époque après une perte d'état", function () {
    for (const [f, t] of Object.entries(traces)) {
      const ids = Object.keys(t.steps.at(-1).expected.tickets);
      ids.forEach((id, i) => {
        expect(id, f).to.match(A.RE_IDENTIFIANT_TICKET);
        expect(id).to.equal(`apr-${String(i + 1).padStart(4, "0")}`);
      });
    }
    // Un service reconstruit sans son état reçoit une autre époque : ses identifiants ne reprennent pas ceux d'avant (EX-7.1).
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, epoque: "k7", parametres: { expire_after_ms: E, approver_set: { source: "statique", chain_id: null, registry: null, set: null, members: [ADR(1), ADR(2), ADR(3)], threshold: { required: 2, size: 3 } }, separation: { self_approval: "interdite", identities: [] } } });
    const r = s.traiter({ kind: "evaluer", at: T("09:00:00.000"), data: { request: demande("t", {}), evaluation: { rule: "r", decision: "a_approuver", contest_ms: 0, opening: null } } });
    expect(r.response.ticket).to.equal("apr-k7-0001");
    expect(r.response.ticket).to.match(A.RE_IDENTIFIANT_TICKET);
    expect(() => new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, epoque: "K-7", parametres: { expire_after_ms: E, approver_set: { source: "statique", chain_id: null, registry: null, set: null, members: [ADR(1)], threshold: { required: 1, size: 1 } }, separation: { self_approval: "interdite", identities: [] } } })).to.throw();
  });

  it("EX-12.6 : chaque réponse à evaluer est l'une des sept combinaisons d'EX-7.16, à neuf membres (révision 0.5) ; EX-3.1 : autorise lié à un ticket seulement après scellement approuve", function () {
    const vues = new Set();
    for (const [f, t] of Object.entries(traces)) {
      const scelles = new Set();
      t.steps.forEach((s, i) => {
        const r = s.expected.response;
        if (["acquitter", "expiration"].includes(s.input.kind) && s.expected.tickets[s.input.data.ticket] === "approuve") scelles.add(s.input.data.ticket);
        if (s.input.kind !== "evaluer" || r === null) return;
        expect(A.combinaisonAdmise(r), `${f} pas ${i + 1} : ${JSON.stringify(r)}`).to.equal(true);
        expect(Object.keys(r)).to.deep.equal(["rule", "decision", "ticket", "ticket_state", "approval", "approver_set", "policy_version", "policy_sha256", "approval_sha256"]);
        vues.add(`${r.decision}/${r.ticket_state}`);
        if (r.ticket_state === "nouveau") expect(A.erreursSchema(r.approver_set, SCHEMAS, "approver_set"), `${f} pas ${i + 1}`).to.deep.equal([]);
        if (r.ticket !== null && r.decision === "autorise") expect(scelles.has(r.ticket), `${f} pas ${i + 1}`).to.equal(true);
      });
    }
    expect([...vues].sort()).to.deep.equal(["a_approuver/en_attente", "a_approuver/nouveau", "autorise/approuve", "autorise/null", "refuse/expire", "refuse/null", "refuse/refuse"]);
    // Toute autre forme est refusée.
    const ok = { rule: "r", decision: "a_approuver", ticket: "apr-0001", ticket_state: "en_attente", approval: null, approver_set: null, ...EPINGLAGE(V1) };
    expect(A.combinaisonAdmise(ok)).to.equal(true);
    for (const mauvaise of [{ ...ok, ticket_state: "nouveau" }, { ...ok, decision: "autorise" }, { ...ok, approval: { decision: "approuve", ticket: "apr-0001" } }, { ...ok, ticket: "APR-1" }, { ...ok, ticket: null, ticket_state: null }, { ...ok, decision: "autorise", ticket_state: "approuve", approval: { decision: "approuve", ticket: "apr-0002" } }, (({ approver_set, ...r }) => r)(ok), (({ policy_version, ...r }) => r)(ok), (({ policy_sha256, ...r }) => r)(ok), (({ approval_sha256, ...r }) => r)(ok), { ...ok, approval_sha256: "ab" }, { ...ok, policy_version: "" }, { ...ok, policy_version: "v".repeat(129) }, { ...ok, policy_sha256: A.empreinteSynthetique(V1).slice(2) }, { ...ok, policy_sha256: "0x" + "A".repeat(64) }, { ...ok, contest_ms: 0 }]) expect(A.combinaisonAdmise(mauvaise), JSON.stringify(mauvaise)).to.equal(false);
    expect(A.combinaisonAdmise({ ...ok, policy_version: "v".repeat(128) })).to.equal(true);
  });

  it("remises des traces : forme d'EX-8.8, exactement t signatures (EX-7.28, t = effective_required), acceptées par SG-1 à SG-7 (EX-9.11, CT-2 EX-7.5)", function () {
    let auDessusDuSeuil = 0;
    for (const [f, t] of Object.entries(traces)) {
      // launched_by de chaque demande : celui de la requête evaluer dont la réponse a créé le ticket (nouveau).
      const demandeurs = Object.fromEntries(t.steps.filter((s) => s.input.kind === "evaluer" && s.expected.response?.ticket_state === "nouveau").map((s) => [s.expected.response.ticket, s.input.data.request.delegation.launched_by]));
      const retenues = t.steps.filter((s) => s.input.kind === "ouvrir").map((s) => ({ seq: s.input.data.request_seq, ticket: s.input.data.ticket, hash: s.input.data.request_hash, ts: s.input.data.request_ts, launched_by: demandeurs[s.input.data.ticket] }));
      t.steps.forEach((s, k) => {
        if (s.expected.remises.length === 0) return;
        const { service } = A.rejouerTrace({ ...t, steps: t.steps.slice(0, k + 1) }, { schemas: SCHEMAS });
        for (const remise of s.expected.remises) {
          if (remise.approval.decision === "expire") continue;
          const doc = service.documentTicket(remise.ticket);
          expect(remise.approval.approvers.length, `${f} ${remise.remise_id}`).to.equal(doc.effective_required);
          expect(remise.approval.threshold, `${f} ${remise.remise_id}`).to.deep.equal(doc.approver_set.threshold);
          if (doc.effective_required > remise.approval.threshold.required) auDessusDuSeuil += 1;
        }
      });
      for (const s of t.steps) for (const remise of s.expected.remises) {
        expect(A.erreursSchema(remise, SCHEMAS, "remise")).to.deep.equal([]);
        const a = remise.approval;
        expect(remise.approver_set.source.match(A.RE_SOURCE_REGISTRE) || remise.approver_set.source.match(A.RE_SOURCE_STATIQUE), f).to.not.equal(null);
        const context = { org_id: t.org_id, journal_id: t.journal_id, retained: retenues.filter((x) => x.ticket === remise.ticket && x.hash === a.request_hash), decided: [], expire_after_ms: t.expire_after_ms, separation: t.separation, write_at: s.input.at };
        expect(A.verifierRemise(remise, context, { schemas: SCHEMAS }), `${f} ${remise.remise_id}`).to.deep.equal({ result: "scelle", reason: null, check: null });
      }
    }
    // Trace jeu-seuil-abaisse : seuil ramené à 1 pendant l'attente, deux signatures exigées (EX-8.6).
    expect(auDessusDuSeuil).to.be.at.least(1);
  });

  it("EX-A.6 : les votes acceptés portent de vraies signatures EIP-191 des comptes de A.2 sur D_A", function () {
    for (const [f, t] of Object.entries(traces)) {
      const hachages = Object.fromEntries(t.steps.filter((s) => s.input.kind === "ouvrir").map((s) => [s.input.data.ticket, s.input.data.request_hash]));
      for (const s of t.steps.filter((x) => x.input.kind === "voter" && x.expected.accepted)) {
        const d = s.input.data;
        const n = A.normaliserSignature(d.signature);
        const Aobj = A.objetA({ decision: d.decision, journal_id: t.journal_id, org_id: t.org_id, request_hash: hachages[d.ticket], ticket: d.ticket });
        expect(J.verifierSignatureApprobation(Aobj, n.signature, d.approver).ok, `${f} ${s.input.at}`).to.equal(true);
        expect(CONSTANTES.accounts.map((c) => c.address)).to.include(d.approver);
      }
    }
  });

  it("EX-7.10, EX-7.11 : échéance = request_ts + E ; raisons d'expiration de la table, dans les traces", function () {
    const raisons = new Set();
    for (const [f, t] of Object.entries(traces)) for (const s of t.steps) {
      // Un ouvrir tardif sur un ticket que le noyau a expiré avant toute ouverture (T17 depuis reserve) rend l'état courant, sans échéance.
      if (s.input.kind === "ouvrir" && s.expected.response) expect(s.expected.response.deadline, f).to.equal(s.expected.response.state === "expire" && s.expected.response.deadline === null ? null : J.horodatage(Date.parse(s.input.data.request_ts) + t.expire_after_ms));
      for (const r of s.expected.remises) if (r.approval.decision === "expire") raisons.add(r.approval.reason);
    }
    expect([...raisons].sort()).to.deep.equal(Object.values(A.RAISONS_EXPIRATION).sort());
  });

  it("EX-7.24 : arguments, événement retenue, pièce et valeurs de portée effacés au passage en consomme, clos ou abandonne ; aucun condensé des arguments en clair dans la trace", function () {
    for (const [f, t] of Object.entries(traces)) {
      const { service } = A.rejouerTrace(t, { schemas: SCHEMAS });
      for (const id of Object.keys(service.etats())) {
        const doc = service.documentTicket(id);
        const evaluer = t.steps.find((s) => s.input.kind === "evaluer" && s.expected.response?.ticket === id);
        if (["consomme", "clos", "abandonne"].includes(doc.state)) {
          expect([doc.request.arguments, doc.request.retained_event, doc.request.arguments_piece, doc.opening?.scope.values ?? null], `${f} ${id}`).to.deep.equal([null, null, null, null]);
          for (const v of Object.values(evaluer.input.data.request.arguments)) if (typeof v === "string" && v.length > 8) expect(JSON.stringify(doc), `${f} ${id}`).to.not.include(v);
        }
        const condense = J.sha256(Buffer.from(J.canonicaliserJCSIntegral(evaluer.input.data.request.arguments), "utf8"));
        expect(JSON.stringify(doc), `${f} ${id}`).to.not.include(condense.slice(2));
      }
    }
  });

  it("EX-7.13 : une escalade est inscrite dans la trace du ticket et ne change ni l'état ni l'échéance", function () {
    const t = traces["expire-sans-vote.json"];
    const { service } = A.rejouerTrace({ ...t, steps: t.steps.slice(0, 6) }, { schemas: SCHEMAS });
    const doc = service.documentTicket("apr-0001");
    expect(doc.transitions.filter((x) => x.input === "escalade").map((x) => [x.at, x.from, x.to])).to.deep.equal([[T("09:30:00.200"), "ouvert", "ouvert"], [T("09:50:00.200"), "ouvert", "ouvert"]]);
    expect(doc.deadline).to.equal(T("10:00:00.200"));
  });

  it("EX-5.4, EX-5.6 : la fenêtre s'ouvre à approval.at pour duration_ms et max_calls ; une fenêtre de même portée est remplacée ; épuisée ou finie, elle est retirée", function () {
    const t = traces["fenetre-ouvrante.json"];
    const fenetres = (kind, ticket) => t.steps.find((s) => s.input.kind === kind && s.input.data.ticket === ticket).expected.windows;
    const portee = { policy_version: V1, rule: "paiement de 1000 a 5000 CHF", tool: "sap.payments.create", launched_by: "u.martin@assureur-demo.example", values: ["CH9300762011623852957"] };
    expect(fenetres("acquitter", "apr-0002")).to.deep.equal([]);
    expect(fenetres("acquitter", "apr-0001")).to.deep.equal([{ scope: portee, start: T("09:15:02.950"), end: T("09:25:02.950"), remaining: 3, ticket: "apr-0001" }]);
    expect(fenetres("acquitter", "apr-0003")).to.deep.equal([{ scope: portee, start: T("09:15:03.950"), end: T("09:25:03.950"), remaining: 3, ticket: "apr-0003" }]);
    const couverts = t.steps.filter((s) => s.input.kind === "evaluer" && s.expected.response?.decision === "autorise");
    expect(couverts.map((s) => s.expected.windows.map((w) => w.remaining))).to.deep.equal([[2], [1], []]);
    expect(t.steps.find((s) => s.input.kind === "horloge" && s.input.at === T("09:31:01.899")).expected.windows.map((w) => w.ticket)).to.deep.equal(["apr-0004"]);
    expect(t.steps.at(-1).expected.windows).to.deep.equal([]);
  });

  it("EX-9.10 : ordre des raisons de refus d'un vote", function () {
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, parametres: { expire_after_ms: E, approver_set: { source: "statique", chain_id: null, registry: null, set: null, members: [ADR(1), ADR(2), ADR(3)], threshold: { required: 2, size: 3 } }, separation: { self_approval: "interdite", identities: [{ launched_by: "u.martin@assureur-demo.example", addresses: [ADR(3)] }] } } });
    const ev = { rule: "r", decision: "a_approuver", contest_ms: 0, opening: null };
    const vote = (at, ticket, compte, decision, o = {}) => ({ kind: "voter", at: T(at), data: { ticket, approver: ADR(compte), decision, signature: o.signature ?? A.signerVote(COMPTE[compte], { decision, journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: o.hash ?? "0x" + "11".repeat(32), ticket }), reason: o.reason ?? null, session_identity: null } });
    const raison = (e) => s.traiter(e).reason;
    expect(raison(vote("09:00:00.000", "apr-0001", 1, "approuve"))).to.equal("ticket_inconnu");
    s.traiter({ kind: "evaluer", at: T("09:00:00.000"), data: { request: demande("t", {}), evaluation: ev } });
    expect(raison(vote("09:00:01.000", "apr-0001", 1, "approuve"))).to.equal("ticket_non_ouvert");
    s.traiter({ kind: "ouvrir", at: T("09:00:02.000"), data: { ticket: "apr-0001", request_hash: "0x" + "11".repeat(32), request_seq: 1, request_ts: T("09:00:01.500") } });
    expect(raison(vote("09:00:03.000", "apr-0001", 1, "approuve", { hash: "0x" + "22".repeat(32) }))).to.equal("signature_invalide");
    expect(raison(vote("09:00:04.000", "apr-0001", 4, "approuve"))).to.equal("hors_jeu");
    expect(raison(vote("09:00:05.000", "apr-0001", 3, "approuve"))).to.equal("auto_approbation");
    expect(raison(vote("09:00:06.000", "apr-0001", 1, "approuve", { reason: "x".repeat(1025) }))).to.equal("motif_trop_long");
    expect(raison(vote("09:00:07.000", "apr-0001", 1, "approuve", { reason: "é".repeat(1024) }))).to.equal(null);
    expect(raison(vote("09:00:08.000", "apr-0001", 1, "approuve"))).to.equal("vote_identique");
    expect(raison(vote("09:00:09.000", "apr-0001", 2, "approuve"))).to.equal(null);
    expect(s.etats()).to.deep.equal({ "apr-0001": "a_remettre" });
    expect(raison(vote("09:00:10.000", "apr-0001", 2, "refuse"))).to.equal("ticket_clos_aux_votes");
  });

  it("EX-9.7 (complément du 2026-12-27 ; audit du 2026-12-01, constat W-4) : en production, la référence refuse un vote signé sur D_A (signature_invalide) et reçoit le même vote signé sur le texte lisible ; en développement, elle reçoit les deux", function () {
    const jeu = { source: "statique", chain_id: null, registry: null, set: null, members: [ADR(1), ADR(2), ADR(3)], threshold: { required: 2, size: 3 } };
    const h = "0x" + "11".repeat(32);
    const A0 = (decision) => ({ decision, journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: h, ticket: "apr-0001" });
    const monter = (environment) => {
      const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, environment, policy_version: V1, parametres: { expire_after_ms: E, approver_set: jeu, separation: { self_approval: "permise", identities: [] } } });
      s.traiter({ kind: "evaluer", at: T("09:00:00.000"), data: { request: demande("t", {}), evaluation: { rule: "r", decision: "a_approuver", contest_ms: 0, opening: null } } });
      s.traiter({ kind: "ouvrir", at: T("09:00:02.000"), data: { ticket: "apr-0001", request_hash: h, request_seq: 1, request_ts: T("09:00:01.500") } });
      return s;
    };
    const vote = (at, compte, decision, signature) => ({ kind: "voter", at: T(at), data: { ticket: "apr-0001", approver: ADR(compte), decision, signature, reason: null, session_identity: null } });
    const texte = (compte, decision) => COMPTE[compte].signMessageSync(J.texteApprobation(A0(decision)));
    const prod = monter("production");
    expect(prod.traiter(vote("09:00:03.000", 1, "approuve", A.signerVote(COMPTE[1], A0("approuve")))).reason, "production, D_A").to.equal("signature_invalide");
    expect(prod.traiter(vote("09:00:04.000", 1, "approuve", texte(1, "approuve"))).accepted, "production, texte").to.equal(true);
    expect(prod.traiter(vote("09:00:05.000", 2, "approuve", texte(2, "refuse"))).reason, "production, texte d'une autre décision").to.equal("signature_invalide");
    const dev = monter("developpement");
    expect(dev.traiter(vote("09:00:03.000", 1, "approuve", A.signerVote(COMPTE[1], A0("approuve")))).accepted, "développement, D_A").to.equal(true);
    expect(dev.traiter(vote("09:00:04.000", 2, "approuve", texte(2, "approuve"))).accepted, "développement, texte").to.equal(true);
  });

  it("service avec la politique de 4.3 : évaluation, ticket ouvrant, fenêtre ouverte puis consommée par le service (EX-6.1, EX-5.5, EX-7.22)", function () {
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, politique: POLITIQUE_ASSUREUR, parametres: { expire_after_ms: E, approver_set: { source: "statique", chain_id: null, registry: null, set: null, members: [ADR(1), ADR(2), ADR(3)], threshold: { required: 2, size: 3 } }, separation: POLITIQUE_ASSUREUR.separation } });
    const args = (amount) => ({ claim_id: "2026-1", amount, currency: "CHF", beneficiary_iban: "CH9300762011623852957" });
    const r1 = s.traiter({ kind: "evaluer", at: T("09:00:00.000"), data: { request: demande("sap.payments.create", args("2500.00")) } });
    expect(r1.response).to.deep.include({ rule: "paiement de 1000 a 5000 CHF", decision: "a_approuver", ticket: "apr-0001", ticket_state: "nouveau" });
    expect(s.documentTicket("apr-0001").opening.scope.values).to.deep.equal(["CH9300762011623852957"]);
    s.traiter({ kind: "ouvrir", at: T("09:00:01.000"), data: { ticket: "apr-0001", request_hash: "0x" + "33".repeat(32), request_seq: 5, request_ts: T("09:00:00.500") } });
    const remises = [[1, 1], [2, 2]].flatMap(([i, c]) => s.traiter({ kind: "voter", at: T(`09:0${i}:00.000`), data: { ticket: "apr-0001", approver: ADR(c), decision: "approuve", signature: A.signerVote(COMPTE[c], { decision: "approuve", journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: "0x" + "33".repeat(32), ticket: "apr-0001" }), reason: null, session_identity: null } }).remises);
    expect(s.etats()).to.deep.equal({ "apr-0001": "a_remettre" });
    expect(remises.map((r) => r.remise_id)).to.deep.equal(["apr-0001/1"]);
    const approval = A.approvalScelle(remises[0].approval, T("09:02:59.000"));
    const sc = s.traiter({ kind: "acquitter", at: T("09:03:00.000"), data: { remise_id: "apr-0001/1", ticket: "apr-0001", result: "scelle", reason: null, seq: 6, hash: "0x" + "44".repeat(32), at: T("09:02:59.000"), decision: "approuve", held: false, approval } });
    expect(sc.windows).to.have.length(1);
    expect(s.documentTicket("apr-0001").sealed.approval).to.deep.equal(approval);
    const r2 = s.traiter({ kind: "evaluer", at: T("09:10:00.000"), data: { request: demande("sap.payments.create", args("3000.00")) } });
    // Épinglage de la version de départ : empreinte synthétique, condensé de l'approval de trace des paramètres de ce service (jeu statique).
    expect(r2.response).to.deep.equal({ rule: "paiement de 1000 a 5000 CHF [fenetre apr-0001 2026-11-12T17:02:59.000Z]", decision: "autorise", ticket: null, ticket_state: null, approval: null, approver_set: null, policy_version: V1, policy_sha256: A.empreinteSynthetique(V1), approval_sha256: A.condenseApproval(A.approvalTrace(s.parametres)) });
    expect(r2.windows[0].remaining).to.equal(19);
  });

  it("EX-8.3 : un service à jeu registre jamais lu répond non_pret ; EX-14.1 : le plafond ne vaut que pour a_approuver", function () {
    const t = traces["non-pret.json"];
    expect(t.steps[0].expected).to.deep.include({ accepted: false, reason: "non_pret", response: null });
    const p = traces["plafond.json"];
    expect(p.steps.map((s) => s.expected.reason)).to.deep.equal([null, null, null, "plafond_atteint", null, null, null, null]);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : remises et signatures (section 9, SG-1 à SG-7, annexe A.7 et A.8)", function () {
  const cas = ["valides", "invalides"].flatMap((rep) => fichiers("decisions", rep).map((f) => [rep, f, lire("decisions", rep, f)]));

  it("decisions/ : chaque remise reçoit le résultat et la raison attendus, dans l'ordre de SG-1 à SG-7", function () {
    for (const [rep, f, c] of cas) {
      expect(A.erreursSchema(c, SCHEMAS, "cas_remise"), f).to.deep.equal([]);
      const r = A.verifierRemise(c.remise, c.context, { schemas: SCHEMAS });
      expect({ result: r.result, reason: r.reason }, `${rep}/${f}`).to.deep.equal(c.expected);
      expect(r.check, `${rep}/${f}`).to.equal(c.check);
      if (rep === "valides") expect(A.erreursSchema(c.remise, SCHEMAS, "remise"), f).to.deep.equal([]);
    }
  });

  it("EX-A.8 : au moins un cas par raison de refus du noyau, et les cas particuliers exigés", function () {
    const raisons = new Set(cas.filter(([rep]) => rep === "invalides").map(([, , c]) => c.expected.reason));
    for (const r of ["remise_mal_formee", "ticket_inconnu", "request_hash_different", "ticket_deja_decide", "echeance_depassee", "signature_invalide", "approbateur_hors_jeu", "approbateur_double", "seuil_different_du_jeu", "expire_avec_signatures", "seuil_non_atteint", "auto_approbation"]) expect(raisons.has(r), r).to.equal(true);
    const ids = new Set(cas.map(([, , c]) => c.id));
    for (const id of ["approbation-2-sur-3", "refus-2-sur-3", "expiration-sans-signature", "jeu-statique", "ct1-apr-2201", "sg5-signature-sur-la-chaine", "sg5-approuve-pour-refuse", "sg5-autre-journal", "sg5-s-haut", "sg4-ecriture-a-l-echeance", "sg1-remise-id-autre-ticket", "sg6-taille-differente-des-membres", "sg7-auto-approbation", "separation-permise"]) expect(ids.has(id), id).to.equal(true);
    // SG-7 (CT-2 EX-7.5) : le cas separation-non-verifiee-par-le-noyau, valide avant la version 0.3 de CT-2, est passé dans invalides/ ; le même sous permise reste valide.
    expect(ids.has("separation-non-verifiee-par-le-noyau")).to.equal(false);
    const sg7 = cas.find(([, , c]) => c.id === "sg7-auto-approbation");
    const permise = cas.find(([, , c]) => c.id === "separation-permise");
    expect([sg7[0], permise[0]]).to.deep.equal(["invalides", "valides"]);
    expect(permise[2].remise).to.deep.equal(sg7[2].remise);
    expect([sg7[2].context.separation.self_approval, permise[2].context.separation.self_approval]).to.deep.equal(["interdite", "permise"]);
    // Ordre de SG-1 à SG-7 et des raisons de SG-6 : chaque paire de vérifications voisines en échec a son cas.
    const ordre = Object.fromEntries(cas.filter(([, , c]) => c.id.startsWith("ordre-")).map(([, , c]) => [c.id, c.expected.reason]));
    expect(ordre).to.deep.equal({ "ordre-sg1-sg2": "remise_mal_formee", "ordre-sg2-sg3": "request_hash_different", "ordre-sg3-sg4": "ticket_deja_decide", "ordre-sg4-sg5": "echeance_depassee", "ordre-sg5-sg6": "signature_invalide", "ordre-sg6-double-hors-jeu": "approbateur_double", "ordre-sg6-hors-jeu-seuil": "approbateur_hors_jeu", "ordre-sg6-seuil-expire": "seuil_different_du_jeu", "ordre-sg6-seuil-non-atteint": "seuil_different_du_jeu", "ordre-sg6-sg7": "approbateur_hors_jeu" });
    const echeance = cas.find(([, , c]) => c.id === "sg4-ecriture-a-l-echeance")[2];
    expect(Date.parse(echeance.context.write_at)).to.equal(Date.parse(echeance.context.retained[0].ts) + echeance.context.expire_after_ms);
  });

  it("A.8 : normalisation d'EX-9.3 ; chaque forme normalisée recouvre la même adresse que la forme d'entrée", function () {
    // Quinze cas de recouvrement secp256k1 : plus de deux secondes sous mocha seul, dont c'est le délai par défaut.
    this.timeout(60000);
    const doc = lire("signatures", "normalisation.json");
    expect(Object.keys(doc)).to.deep.equal(["version", "cases"]);
    const M = A.condensesVote({ decision: "approuve", journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: J.sha256(Buffer.from("noortrace/vecteurs/ct3/demande/1", "utf8")), ticket: "apr-0001" }).M;
    for (const c of doc.cases) {
      expect(Object.keys(c)).to.deep.equal(["id", "signature", "expected", "reason"]);
      expect(A.normaliserSignature(c.signature), c.id).to.deep.equal({ signature: c.expected, reason: c.reason });
      if (c.expected === null) continue;
      const adresse = recouvrer(M, c.signature);
      expect(recouvrer(M, c.expected), c.id).to.equal(adresse);
      expect(CONSTANTES.accounts.map((x) => x.address)).to.include(adresse);
      expect(J.verifierSignatureApprobation(A.objetA({ decision: "approuve", journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: J.sha256(Buffer.from("noortrace/vecteurs/ct3/demande/1", "utf8")), ticket: "apr-0001" }), c.expected, adresse).ok).to.equal(true);
    }
    for (const id of ["canonique", "s-haut-v27", "s-haut-v28", "v-0", "v-1", "v-29", "longueur-64", "r-nul", "r-egal-n", "s-nul", "s-egal-n"]) expect(doc.cases.some((c) => c.id === id), id).to.equal(true);
  });

  it("EX-9.1, EX-9.2 : A de CT-1 §6.3 inchangé ; approuve et refuse ne diffèrent que par decision ; signerVote = signerApprobation de journal.mjs", function () {
    const champs = { journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: "0x" + "55".repeat(32), ticket: "apr-0007" };
    const ap = A.objetA({ ...champs, decision: "approuve" });
    const re = A.objetA({ ...champs, decision: "refuse" });
    expect(Object.keys(ap)).to.deep.equal(["decision", "journal_id", "org_id", "request_hash", "ticket"]);
    expect(J.canonicaliserJCS(ap).replace('"approuve"', '"refuse"')).to.equal(J.canonicaliserJCS(re));
    expect(A.condensesVote({ ...champs, decision: "approuve" }).D_A).to.equal(J.condenseApprobation(ap));
    expect(A.signerVote(COMPTE[1], { ...champs, decision: "approuve" })).to.equal(J.signerApprobation(COMPTE[1], ap));
    expect(J.verifierSignatureApprobation(re, A.signerVote(COMPTE[1], { ...champs, decision: "approuve" }), ADR(1)).ok).to.equal(false);
  });

  it("EX-9.7 : une signature des 66 caractères « 0x… » ne recouvre pas l'approbateur ; celle des 32 octets, si", function () {
    const champs = { decision: "approuve", journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: "0x" + "66".repeat(32), ticket: "apr-0008" };
    const { A: Aobj, D_A } = A.condensesVote(champs);
    const surChaine = Signature.from(COMPTE[2].signingKey.sign(hashMessage(D_A))).serialized;
    const surOctets = Signature.from(COMPTE[2].signingKey.sign(hashMessage(getBytes(D_A)))).serialized;
    expect(J.verifierSignatureApprobation(Aobj, surOctets, ADR(2)).ok).to.equal(true);
    expect(J.verifierSignatureApprobation(Aobj, surChaine, ADR(2)).ok).to.equal(false);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : jeu d'approbateurs lu dans un CuratorSet réel (section 8, réseau Hardhat en mémoire)", function () {
  this.timeout(120_000);

  async function deployer() {
    const { ethers } = await network.create();
    const [admin] = await ethers.getSigners();
    const membres = [1, 2, 3].map((i) => COMPTE[i].address);
    const set = await (await ethers.getContractFactory("CuratorSet")).deploy(admin.address, membres, 2);
    const registre = await (await ethers.getContractFactory("CuratorSetRegistry")).deploy(admin.address);
    await set.waitForDeployment();
    await registre.waitForDeployment();
    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const source = { requete: (m, p) => ethers.provider.send(m, p) };
    const approver_set = { source: "registre", chain_id: chainId, registry: (await registre.getAddress()).toLowerCase(), set: (await set.getAddress()).toLowerCase(), members: null, threshold: null };
    return { ethers, admin, set, registre, source, approver_set };
  }

  it("EX-8.1 : organisation sans jeu, chaîne différente, jeu non attendu, jeu sans code, puis lecture complète à une hauteur", async function () {
    const { ethers, set, registre, source, approver_set } = await deployer();
    expect(await A.lireJeu(source, { approver_set, org_id: ORG_ID })).to.deep.equal({ status: "illisible", jeu: null, cause: "organisation_sans_jeu" });
    expect((await A.lireJeu(source, { approver_set: { ...approver_set, chain_id: 2124 }, org_id: ORG_ID })).cause).to.equal("chaine_differente");
    const autreOrg = keccak256(toUtf8Bytes("organisation-sans-code"));
    const sansCode = ethers.Wallet.createRandom().address;
    await (await registre.setCuratorSet(autreOrg, sansCode)).wait();
    // Le registre désigne un autre jeu que celui que la politique épingle : illisible, jeu_non_attendu (pas 2).
    expect((await A.lireJeu(source, { approver_set, org_id: autreOrg })).cause).to.equal("jeu_non_attendu");
    expect((await A.lireJeu(source, { approver_set: { ...approver_set, set: sansCode.toLowerCase() }, org_id: autreOrg })).cause).to.equal("jeu_sans_code");
    await (await registre.setCuratorSet(ORG_ID, await set.getAddress())).wait();
    const lu = await A.lireJeu(source, { approver_set, org_id: ORG_ID, adresses: [1, 2, 3].map(ADR) });
    expect(lu.status).to.equal("lu");
    const H = await ethers.provider.getBlockNumber();
    expect(lu.jeu).to.deep.equal({ chain_id: approver_set.chain_id, registry: approver_set.registry, set: (await set.getAddress()).toLowerCase(), height: H, block_hash: (await ethers.provider.getBlock(H)).hash, threshold: { required: 2, size: 3 }, members: A.trierAdresses([1, 2, 3].map(ADR)) });
    expect(A.erreursSchema(lu.jeu, SCHEMAS, "jeu")).to.deep.equal([]);
    // Sans adresse connue, la liste est reconstituée par CuratorAdded et CuratorRemoved.
    expect(await A.lireJeu(source, { approver_set, org_id: ORG_ID, adresses: [] })).to.deep.equal(lu);
    // Une adresse connue non membre ne change rien.
    expect(await A.lireJeu(source, { approver_set, org_id: ORG_ID, adresses: [ADR(1), ADR(4)] })).to.deep.equal(lu);
  });

  it("EX-8.5, EX-8.6 : surveillance du jeu figé ; un membre retiré donne un nouveau gel ; une réassignation donne une lecture illisible jeu_non_attendu, sans nouveau gel", async function () {
    const { ethers, set, registre, source, approver_set } = await deployer();
    await (await registre.setCuratorSet(ORG_ID, await set.getAddress())).wait();
    const gel = (await A.lireJeu(source, { approver_set, org_id: ORG_ID, adresses: [1, 2, 3, 4].map(ADR) })).jeu;
    expect(await A.changementsJeu(source, { jeu: gel, org_id: ORG_ID, jusqua: await ethers.provider.getBlockNumber() })).to.deep.equal([]);
    // Service : un ticket figé sur ce jeu, approuvé par les comptes 1 et 2.
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, parametres: { expire_after_ms: E, approver_set, separation: { self_approval: "interdite", identities: [] } } });
    s.traiter({ kind: "jeu_lu", at: T("09:00:00.000"), data: { status: "lu", jeu: gel, cause: null } });
    s.traiter({ kind: "evaluer", at: T("09:00:01.000"), data: { request: demande("t", {}), evaluation: { rule: "r", decision: "a_approuver", contest_ms: 0, opening: null } } });
    const h = "0x" + "77".repeat(32);
    s.traiter({ kind: "ouvrir", at: T("09:00:02.000"), data: { ticket: "apr-0001", request_hash: h, request_seq: 1, request_ts: T("09:00:01.500") } });
    s.traiter({ kind: "jeu_lu", at: T("09:00:03.000"), data: { status: "lu", jeu: gel, cause: null } });
    for (const [i, c] of [[4, 1], [5, 2]]) s.traiter({ kind: "voter", at: T(`09:00:0${i}.000`), data: { ticket: "apr-0001", approver: ADR(c), decision: "approuve", signature: A.signerVote(COMPTE[c], { decision: "approuve", journal_id: JOURNAL_ID, org_id: ORG_ID, request_hash: h, ticket: "apr-0001" }), reason: null, session_identity: null } });
    expect(s.etats()).to.deep.equal({ "apr-0001": "verification" });
    // Le compte 2 est retiré, le compte 4 ajouté : changements constatés, nouvelle lecture différente.
    await (await set.addCurator(COMPTE[4].address)).wait();
    await (await set.removeCurator(COMPTE[2].address)).wait();
    const changements = await A.changementsJeu(source, { jeu: gel, org_id: ORG_ID, jusqua: await ethers.provider.getBlockNumber() });
    expect(changements.map((c) => c.event)).to.deep.equal(["CuratorAdded", "CuratorRemoved"]);
    const relu = (await A.lireJeu(source, { approver_set, org_id: ORG_ID, adresses: gel.members })).jeu;
    expect(relu.members).to.deep.equal(A.trierAdresses([1, 3, 4].map(ADR)));
    const r = s.traiter({ kind: "jeu_lu", at: T("09:00:06.000"), data: { status: "lu", jeu: relu, cause: null } });
    expect(r.tickets).to.deep.equal({ "apr-0001": "ouvert" });
    expect(s.documentTicket("apr-0001").votes.find((v) => v.approver === ADR(2))).to.deep.include({ status: "ecarte", cause: "hors_jeu" });
    // Réassignation de l'organisation : CuratorSetAssigned.
    const set2 = await (await ethers.getContractFactory("CuratorSet")).deploy((await ethers.getSigners())[0].address, [1, 2, 4].map((i) => COMPTE[i].address), 3);
    await set2.waitForDeployment();
    await (await registre.setCuratorSet(ORG_ID, await set2.getAddress())).wait();
    expect((await A.changementsJeu(source, { jeu: relu, org_id: ORG_ID, jusqua: await ethers.provider.getBlockNumber() })).map((c) => c.event)).to.deep.equal(["CuratorSetAssigned"]);
    const lecture = await A.lireJeu(source, { approver_set, org_id: ORG_ID, adresses: [] });
    expect(lecture).to.deep.equal({ status: "illisible", jeu: null, cause: "jeu_non_attendu" });
    const avantReassignation = s.documentTicket("apr-0001").approver_set;
    const r2 = s.traiter({ kind: "jeu_lu", at: T("09:00:07.000"), data: lecture });
    expect(r2.tickets).to.deep.equal({ "apr-0001": "ouvert" });
    expect(s.documentTicket("apr-0001").approver_set).to.deep.equal(avantReassignation);
    expect(s.documentTicket("apr-0001").set_reassigned).to.equal(true);
    // Lu sans épinglage, le jeu 2 serait un autre jeu (adresse, seuil 3 sur 3).
    const jeu2 = (await A.lireJeu(source, { approver_set: { ...approver_set, set: (await set2.getAddress()).toLowerCase() }, org_id: ORG_ID, adresses: [] })).jeu;
    expect(jeu2.threshold).to.deep.equal({ required: 3, size: 3 });
    expect(A.memeJeu(jeu2, relu)).to.equal(false);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : comportement du mandataire pendant l'attente (section 11, décision ouverte 4)", function () {
  const JEU = { threshold: { required: 2, size: 3 }, members: A.trierAdresses([ADR(1), ADR(2), ADR(3)]), source: "jeu statique de la politique vecteurs-ct3-1" };
  const reponse = (decision, ticket, ticket_state, approval = null) => ({ rule: "r", decision, ticket, ticket_state, approval, approver_set: ticket_state === "nouveau" ? JEU : null, ...EPINGLAGE(V1) });
  const scelle = (decision, ticket = "apr-0001") => ({ decision, ticket });
  /** Contexte de politique du noyau (CT-2 EX-7.16, révision 0.8) : la seule version épinglée V1, requête et retenue sous V1. */
  const POL = { versions: { [V1]: DETENUE(V1) }, versionRequete: V1, versionRetenue: V1 };

  it("EX-11.1 : le mode de la configuration de référence est erreur ; retenir est signalé, et hors du délai des hôtes (EX-11.2)", function () {
    expect(A.MODE_ATTENTE_DEFAUT).to.equal("erreur");
    expect(A.avertissementsModeAttente({ mode: "erreur", hold_timeout_ms: 50000 })).to.deep.equal([]);
    expect(A.avertissementsModeAttente({ mode: "retenir", hold_timeout_ms: 4000 }, { delaisHotesMs: [5000, 60000] })).to.have.length(1);
    expect(A.avertissementsModeAttente({ mode: "retenir", hold_timeout_ms: 50000 }, { delaisHotesMs: [5000, 60000] })).to.have.length(2);
  });

  it("EX-11.3, EX-11.7 : en mode erreur, le signal d'approbation aussitôt, résultat isError qui porte { ticket, state } (CT-2 EX-4.49), jamais une erreur JSON-RPC", function () {
    // Le second objet d'EX-4.49 de CT-2 (ticket apr-1192, hôte moderne), lu dans la spécification.
    const ct2 = fs.readFileSync(path.join(SPEC, "CT-2-enregistreur.md"), "utf8");
    const ex449 = ct2.slice(ct2.indexOf("**EX-4.49**"), ct2.indexOf("**EX-4.50**"));
    const objet = [...ex449.matchAll(/```text\n(\{[^\n]+\})\n```/g)].map((m) => m[1])[1];
    const signal = (ticket, state, o) => A.actionMandataire(reponse(...{ en_attente: ["a_approuver", ticket, "en_attente"], nouveau: ["a_approuver", ticket, "nouveau"], refuse: ["refuse", ticket, "refuse", scelle("refuse", ticket)], expire: ["refuse", ticket, "expire", scelle("expire", ticket)] }[state]), { decisionScellee: ["refuse", "expire"].includes(state) ? scelle(state, ticket) : null, politique: POL, ...o });
    for (const etat of ["nouveau", "en_attente"]) {
      const r = signal("apr-1192", etat);
      expect(r.action, etat).to.equal("resultat");
      expect(JSON.stringify(r.result), etat).to.equal(objet);
      const herite = signal("apr-1192", etat, { hoteModerne: false });
      const { resultType, ...sans } = JSON.parse(objet);
      expect([resultType, JSON.stringify(herite.result)], etat).to.deep.equal(["complete", JSON.stringify(sans)]);
    }
    for (const etat of ["refuse", "expire"]) {
      const r = signal("apr-0001", etat);
      expect(r.result.content).to.deep.equal([{ type: "text", text: `noortrace: appel soumis a approbation ; ticket=apr-0001 ; state=${etat}` }]);
      expect(r.result._meta).to.deep.equal({ "io.modelcontextprotocol/serverInfo": C.IDENTITE_ENREGISTREUR, "noortrace/approval": { ticket: "apr-0001", state: etat } });
      expect(r.result).to.not.have.property("structuredContent");
      expect(r.result.isError).to.equal(true);
    }
    expect(A.texteSignalApprobation("apr-1192", "en_attente")).to.equal("noortrace: appel soumis a approbation ; ticket=apr-1192 ; state=en_attente");
    expect(() => A.texteSignalApprobation("apr 1;2", "en_attente")).to.throw();
    expect(() => A.texteSignalApprobation("apr-1192", "approuve")).to.throw();
    // Ticket approuve : relais seulement après RL-1 à RL-4, sous l'approval scellé par le noyau, jamais celui du service (CT-2 EX-7.12, EX-7.21).
    expect(A.actionMandataire(reponse("autorise", "apr-0001", "approuve", scelle("approuve")), { decisionScellee: scelle("approuve"), politique: POL })).to.deep.equal({ action: "verifier_relais", ticket: "apr-0001", approval: scelle("approuve") });
    expect(A.actionMandataire(reponse("autorise", null, null), { politique: POL })).to.deep.equal({ action: "relayer", approval: null });
    // -32015 n'existe plus (CT-2 4.4, EX-4.24).
    expect(C.ERREURS).to.not.have.property("APPROBATION");
  });

  it("EX-12.6 : une réponse hors des sept combinaisons, ou dont l'approval n'est pas celui que le noyau a scellé, est une indisponibilité du service : -31010, raison approbation, approval_response_invalid consigné, jamais un relais", function () {
    const degrade = { action: "erreur", error: C.erreurEnregistreur("MODE_DEGRADE", { reason: "approbation" }), consigner: "approval_response_invalid" };
    expect(degrade.error.code).to.equal(-31010);
    const jeuIncoherent = { ...JEU, threshold: { required: 2, size: 4 } };
    for (const r of [reponse("autorise", "apr-0001", "approuve", scelle("approuve", "apr-0002")), reponse("autorise", "apr-0001", "approuve", scelle("refuse")), reponse("autorise", "apr-0001", "en_attente"), { ...reponse("a_approuver", "apr-0001", "nouveau"), approver_set: null }, reponse("refuse", "apr-0001", "refuse", null), { ...reponse("autorise", null, null), approver_set: undefined }, { ...reponse("autorise", null, null), rule: 42 }, { ...reponse("a_approuver", "apr-0001", "en_attente"), rule: null }, { ...reponse("a_approuver", "apr-0001", "nouveau"), approver_set: jeuIncoherent }, { ...reponse("a_approuver", "apr-0001", "nouveau"), approver_set: { ...JEU, source: "texte libre" } }]) {
      const rep = JSON.parse(JSON.stringify(r));
      expect(A.actionMandataire(rep, { politique: POL }), JSON.stringify(rep)).to.deep.equal({ ...degrade, raison: "forme" });
      expect(A.actionMandataire(rep, { mode: "retenir", politique: POL }), JSON.stringify(rep)).to.deep.equal({ ...degrade, raison: "forme" });
    }
    // D'une décision scellée, l'approval du service doit être celui du noyau, et le noyau doit en avoir scellé une (RL-1, CT-2 EX-7.16).
    for (const [etat, decision] of [["approuve", "autorise"], ["refuse", "refuse"], ["expire", "refuse"]]) {
      const r = reponse(decision, "apr-0001", etat, scelle(etat));
      expect(A.actionMandataire(r, { politique: POL }), etat).to.deep.equal({ ...degrade, raison: "approval_different" });
      expect(A.actionMandataire(r, { decisionScellee: { ...scelle(etat), reason: "autre" }, politique: POL }), etat).to.deep.equal({ ...degrade, raison: "approval_different" });
      expect(A.resultatDebutAppel(r, { call: "c-1", politique: POL }), etat).to.deep.equal({ error: degrade.error, consigner: "approval_response_invalid", raison: "approval_different" });
    }
    // L'ordre des membres d'un objet JSON n'a pas de sens : la réponse en ordre alphabétique (JCS) est admise (CT-2 EX-7.16).
    const trie = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1)));
    expect(A.actionMandataire(trie(reponse("a_approuver", "apr-0001", "en_attente")), { politique: POL }).action).to.equal("resultat");
    expect(A.actionMandataire(JSON.parse(J.canonicaliserJCSIntegral(reponse("a_approuver", "apr-0001", "nouveau"))), { politique: POL }).action).to.equal("resultat");
    expect(A.combinaisonAdmise(trie(reponse("refuse", null, null)))).to.equal(true);
  });

  it("EX-11.4 (CT-2 EX-4.50) : en mode retenir, au plus une requête retenue par ticket ; les autres reçoivent le signal en_attente ; fin de rétention", function () {
    expect(A.actionMandataire(reponse("a_approuver", "apr-0001", "nouveau"), { mode: "retenir", politique: POL })).to.deep.equal({ action: "retenir", ticket: "apr-0001" });
    expect(A.actionMandataire(reponse("a_approuver", "apr-0001", "en_attente"), { mode: "retenir", politique: POL })).to.deep.equal({ action: "retenir", ticket: "apr-0001" });
    const deja = A.actionMandataire(reponse("a_approuver", "apr-0001", "en_attente"), { mode: "retenir", requeteDejaRetenue: true, politique: POL });
    expect(deja).to.deep.equal({ action: "resultat", result: A.resultatSignalApprobation("apr-0001", "en_attente") });
    expect(A.actionMandataire(reponse("refuse", "apr-0001", "refuse", scelle("refuse")), { mode: "retenir", decisionScellee: scelle("refuse"), politique: POL }).result._meta["noortrace/approval"]).to.deep.equal({ ticket: "apr-0001", state: "refuse" });
    // hold_timeout_ms : signal en_attente, le ticket continue ; décision refuse ou expire : signal de même state ; approuve : relais.
    expect(A.finRetention("apr-0001", "delai")).to.deep.equal({ action: "resultat", result: A.resultatSignalApprobation("apr-0001", "en_attente") });
    expect(A.finRetention("apr-0001", "expire", { hoteModerne: false }).result).to.deep.equal(A.resultatSignalApprobation("apr-0001", "expire", { hoteModerne: false }));
    expect(A.finRetention("apr-0001", "approuve")).to.deep.equal({ action: "relayer" });
    expect(() => A.finRetention("apr-0001", "autre")).to.throw();
  });

  it("CT-2 EX-6.7 : résultat de debutAppel du SDK pour chacune des six lignes de la table, -31010 pour une réponse invalide", function () {
    expect(A.resultatDebutAppel(reponse("autorise", null, null), { call: "c-1", politique: POL })).to.deep.equal({ call: "c-1", decision: "autorise", ticket: null, ticket_state: null });
    expect(A.resultatDebutAppel(reponse("refuse", null, null), { politique: POL })).to.deep.equal({ call: null, decision: "refuse", ticket: null, ticket_state: null });
    expect(A.resultatDebutAppel(reponse("a_approuver", "apr-0001", "nouveau"), { politique: POL })).to.deep.equal({ call: null, decision: "a_approuver", ticket: "apr-0001", ticket_state: "nouveau" });
    expect(A.resultatDebutAppel(reponse("a_approuver", "apr-0001", "en_attente"), { politique: POL })).to.deep.equal({ call: null, decision: "a_approuver", ticket: "apr-0001", ticket_state: "en_attente" });
    expect(A.resultatDebutAppel(reponse("autorise", "apr-0001", "approuve", scelle("approuve")), { call: "c-2", decisionScellee: scelle("approuve"), politique: POL })).to.deep.equal({ call: "c-2", decision: "autorise", ticket: "apr-0001", ticket_state: "approuve" });
    for (const etat of ["refuse", "expire"]) expect(A.resultatDebutAppel(reponse("refuse", "apr-0001", etat, scelle(etat)), { decisionScellee: scelle(etat), politique: POL })).to.deep.equal({ call: null, decision: "refuse", ticket: "apr-0001", ticket_state: etat });
    expect(A.resultatDebutAppel(reponse("autorise", "apr-0001", "en_attente"), { politique: POL })).to.deep.equal({ error: { code: -31010, message: "noortrace: appel bloque, enregistreur en mode degrade", data: { reason: "approbation" } }, consigner: "approval_response_invalid", raison: "forme" });
  });
});

// ---------------------------------------------------------------------------
describe("CT-2 §7.5 : échanges du noyau avec le service, partie calculable (EX-7.14 à EX-7.22, EX-9.4, EX-10.24, EX-12.23)", function () {
  const CT2 = fs.readFileSync(path.join(SPEC, "CT-2-enregistreur.md"), "utf8");
  // Annexe A de CT-2 : l'événement retenue seq 2, la pièce « arguments » du pas 4 (96 octets) et l'appel relayé seq 4.
  const debutA2 = CT2.indexOf("### A.2 L'appel est retenu");
  const RETENUE = JSON.parse(CT2.slice(CT2.indexOf("```json\n", debutA2) + 8, CT2.indexOf("\n```", CT2.indexOf("```json\n", debutA2))));
  const PIECE_ARGS = '{"amount":"7400.00","beneficiary_iban":"[REDIGE:iban]","claim_id":"2026-77812","currency":"CHF"}';
  const RELAYE = JSON.parse(/\n(\{"approval":\{"approvers"[^\n]+)\n/.exec(CT2)[1]);
  const DECISION = RELAYE.approval;
  const E_CT2 = 3600000;
  const ARGS_CLAIR = { claim_id: "2026-77812", amount: "7400.00", currency: "CHF", beneficiary_iban: "CH9300762011623852957" };
  const CLE_MAC = Buffer.from(J.sha256(Buffer.from("noortrace/vecteurs/v0/cle-mac-relais/test", "utf8")).slice(2), "hex");
  const JEU = { threshold: { required: 2, size: 3 }, members: A.trierAdresses([ADR(1), ADR(2), ADR(3)]), source: "jeu statique de la politique vecteurs-ct3-1" };

  it("EX-7.15 : charger porte approval sans service, la liste agrégée triée et les launched_by fixes (requesters) ; le service avertit dans son journal, pas dans sa réponse", function () {
    expect(RETENUE.execution.status).to.equal("retenue");
    const approval = { rules: POLITIQUE_ASSUREUR, mode: "erreur", hold_timeout_ms: 50000, expire_after_ms: E, timeout_ms: 2000, service: { url: null, socket: "/run/x.sock", token: { env: "JETON" }, peer_user: null } };
    const outils = [
      { tool_announced: "sap.payments.create", tool_original: "payments.create", server_alias: "sap", class: "ecriture", effects: null },
      { tool_announced: "crm.claims.get", tool_original: "claims.get", server_alias: "crm", class: "lecture" },
      { tool_announced: "Zeta", tool_original: "Zeta", server_alias: "z", class: "lecture", effects: [{ system: "Z", action: "lecture", object: "x", amount: null, currency: null }] },
    ];
    const hotes = [{ launched_by: "u.martin@assureur-demo.example" }, { launched_by: "${peer_user}" }, { launched_by: "agent-nuit" }, { launched_by: "${oauth_subject}" }, { launched_by: "agent-nuit" }, { launched_by: "Zorro" }];
    const m = A.messageCharger({ org_id: ORG_ID, journal_id: JOURNAL_ID, environment: "developpement", policy_version: "v-ok", policy_sha256: "0x" + "ab".repeat(32), approval, tools: outils, hotes });
    expect(Object.keys(m)).to.deep.equal(["org_id", "journal_id", "environment", "policy_version", "policy_sha256", "approval", "tools", "requesters"]);
    expect(Object.keys(m.approval)).to.deep.equal(["rules", "mode", "hold_timeout_ms", "expire_after_ms", "timeout_ms"]);
    // Un membre __proto__ reçu (propriété propre après JSON.parse) reste un membre de approval, pas un prototype.
    const avecProto = A.messageCharger({ org_id: ORG_ID, journal_id: JOURNAL_ID, environment: "developpement", policy_version: "v-ok", policy_sha256: "0x" + "ab".repeat(32), approval: JSON.parse('{"__proto__":{"mode":"x"},"mode":"erreur","service":{}}'), tools: [], hotes: [] });
    expect(Object.keys(avecProto.approval)).to.deep.equal(["__proto__", "mode"]);
    expect(Object.getPrototypeOf(avecProto.approval)).to.equal(Object.prototype);
    expect(m.tools.map((t) => t.tool_announced)).to.deep.equal(["Zeta", "crm.claims.get", "sap.payments.create"]);
    expect(m.tools[1].effects).to.equal(null);
    expect(m.requesters).to.deep.equal(["Zorro", "agent-nuit", "u.martin@assureur-demo.example"]);
    // Le service reçoit le message complet : réponse sans avertissement, avertissement « aucune entrée pour le demandeur » dans son journal.
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: "v0", parametres: { expire_after_ms: E, approver_set: { source: "statique", threshold: { required: 2, size: 3 }, members: [ADR(1), ADR(2), ADR(3)] }, separation: { self_approval: "interdite", identities: [] } }, schemas: SCHEMAS });
    const { service, ...donnees } = m;
    const r = s.traiter({ kind: "charger", at: T("08:00:00.000"), data: { ...donnees, approval: m.approval } });
    expect(r.accepted).to.equal(true);
    expect(Object.keys(r.response)).to.deep.equal(["policy_version", "policy_sha256", "approval_sha256", "approval_candidates"]);
    // 12.2 (révision 0.5) : approval_sha256 est le SHA-256 du JCS du membre approval reçu ; le noyau le compare au sien (reponseChargerConforme).
    expect(r.response.approval_sha256).to.equal(A.condenseApproval(m.approval));
    expect(A.reponseChargerConforme(r.response, { policy_version: "v-ok", policy_sha256: "0x" + "ab".repeat(32), approval_sha256: A.condenseApproval(m.approval) })).to.equal(true);
    expect(A.reponseChargerConforme(r.response, { policy_version: "v-ok", policy_sha256: "0x" + "ab".repeat(32), approval_sha256: A.condenseApproval({ ...m.approval, mode: "retenir" }) })).to.equal(false);
    expect(A.reponseChargerConforme({ ...r.response, approval_candidates: undefined }, { policy_version: "v-ok", policy_sha256: "0x" + "ab".repeat(32), approval_sha256: A.condenseApproval(m.approval) })).to.equal(false);
    expect(s.journal.map((x) => x.note).filter((n) => n.includes("aucune entrée pour le demandeur"))).to.have.length(2);
    expect(s.journal.some((x) => x.note.includes("agent-nuit"))).to.equal(true);
    // Un requesters qui n'est pas un tableau de chaînes : requete_invalide (EX-12.1).
    expect(s.traiter({ kind: "charger", at: T("08:00:01.000"), data: { ...donnees, requesters: "agent-nuit" } }).reason).to.equal("requete_invalide");
    expect(s.traiter({ kind: "charger", at: T("08:00:02.000"), data: { ...donnees, requesters: [1] } }).reason).to.equal("requete_invalide");
  });

  it("EX-7.16 : une réponse d'evaluer qui porte une décision scellée doit avoir l'approval de la décision que le noyau a scellée, clé pour clé", function () {
    const POL = { versions: { [V1]: DETENUE(V1) }, versionRequete: V1, versionRetenue: V1 };
    const r = (ticket_state, approval) => ({ rule: "paiement > 5000 CHF", decision: ticket_state === "approuve" ? "autorise" : "refuse", ticket: "apr-1192", ticket_state, approval, approver_set: null, ...EPINGLAGE(V1) });
    expect(A.reponseEvaluerApplicable(r("approuve", DECISION), { decisionScellee: DECISION, politique: POL })).to.equal(true);
    expect(A.reponseEvaluerApplicable(r("approuve", DECISION), { decisionScellee: null, politique: POL })).to.equal(false);
    expect(A.reponseEvaluerApplicable(r("approuve", { ...DECISION, reason: "autre motif" }), { decisionScellee: DECISION, politique: POL })).to.equal(false);
    expect(A.reponseEvaluerApplicable(r("approuve", { ...DECISION, at: "2026-11-03T13:52:40.512Z" }), { decisionScellee: DECISION, politique: POL })).to.equal(false);
    const refus = { ...DECISION, decision: "refuse" };
    expect(A.reponseEvaluerApplicable(r("refuse", refus), { decisionScellee: refus, politique: POL })).to.equal(true);
    expect(A.reponseEvaluerApplicable(r("refuse", refus), { decisionScellee: DECISION, politique: POL })).to.equal(false);
    expect(A.reponseEvaluerApplicable({ rule: null, decision: "autorise", ticket: null, ticket_state: null, approval: null, approver_set: null, ...EPINGLAGE(V1) }, { politique: POL })).to.equal(true);
    expect(A.reponseEvaluerApplicable({ rule: "r", decision: "a_approuver", ticket: "apr-1192", ticket_state: "nouveau", approval: null, approver_set: JEU, ...EPINGLAGE(V1) }, { politique: POL })).to.equal(true);
  });

  it("EX-7.17 : refus de sceller la retenue d'un ticket déjà décidé ; deux retenue sans décision admises", function () {
    const refus = A.refuserRetenue("apr-1192", [{ ticket: "apr-1191", seq: 9 }, { ticket: "apr-1192", seq: 3 }]);
    expect(refus).to.deep.equal({ error: { code: -31010, message: "noortrace: appel bloque, enregistreur en mode degrade", data: { reason: "approbation" } }, note: "identifiant_en_collision", ticket: "apr-1192", seq: 3 });
    expect(A.refuserRetenue("apr-1193", [{ ticket: "apr-1192", seq: 3 }])).to.equal(null);
    expect(A.refuserRetenue("apr-1192", [])).to.equal(null);
    // 4.4 pas 6 : une retenue sans décision déjà durable pour ce ticket (service qui garde le ticket en reserve) : rien n'est scellé, ouvrir est renvoyé, signal en_attente.
    expect(A.actionNouveau("apr-1192", { decisions: [], retenues: [{ ticket: "apr-1192", seq: 2, hash: RETENUE.hash }] })).to.deep.equal({ action: "signal", retenue: { seq: 2, hash: RETENUE.hash } });
    expect(A.actionNouveau("apr-1192", { decisions: [], retenues: [{ ticket: "apr-1191", seq: 1, hash: "0x" + "11".repeat(32) }] })).to.deep.equal({ action: "sceller" });
    expect(A.actionNouveau("apr-1192", { decisions: [{ ticket: "apr-1192", seq: 3 }], retenues: [] })).to.deep.equal({ action: "erreur", ...refus });
  });

  it("EX-7.18 : ouvrir porte l'événement retenue tel que scellé et la pièce « arguments » en base64 (annexe A pas 5)", function () {
    const m = A.messageOuvrir(RETENUE, Buffer.from(PIECE_ARGS, "utf8"));
    expect(Object.keys(m)).to.deep.equal(["ticket", "request_hash", "request_seq", "request_ts", "request_event", "arguments_piece"]);
    expect([m.ticket, m.request_hash, m.request_seq, m.request_ts]).to.deep.equal(["apr-1192", RETENUE.hash, 2, "2026-11-03T13:41:07.218Z"]);
    expect(m.request_event).to.deep.equal(RETENUE);
    expect(Buffer.byteLength(PIECE_ARGS)).to.equal(96);
    expect(m.arguments_piece).to.equal("eyJhbW91bnQiOiI3NDAwLjAwIiwiYmVuZWZpY2lhcnlfaWJhbiI6IltSRURJR0U6aWJhbl0iLCJjbGFpbV9pZCI6IjIwMjYtNzc4MTIiLCJjdXJyZW5jeSI6IkNIRiJ9");
    expect(CT2).to.include(m.arguments_piece);
    expect(J.sha256(Buffer.from(m.arguments_piece, "base64"))).to.equal(RETENUE.execution.arguments.sha256);
    // Une référence en ligne donne null.
    const enLigne = { ...RETENUE, execution: { ...RETENUE.execution, arguments: { ...RETENUE.execution.arguments, value: {} } } };
    expect(A.messageOuvrir(enLigne).arguments_piece).to.equal(null);
    expect(() => A.messageOuvrir({ ...RETENUE, execution: { ...RETENUE.execution, status: "executee" } }, Buffer.from(PIECE_ARGS))).to.throw();
  });

  it("EX-7.19 : acquitter, membres non applicables à null (scelle, refuse ticket_deja_decide, refuse, temporaire)", function () {
    const cles = ["remise_id", "ticket", "result", "reason", "seq", "hash", "at", "decision", "held", "approval"];
    const scelle = A.messageAcquitter({ remise_id: "apr-1192/1", ticket: "apr-1192", result: "scelle", seq: 3, hash: "0xa167496bc58e285bd1d1925e15b3d24c147bc9559e0a19065eade18ecf860371", at: DECISION.at, decision: "approuve", held: true, approval: DECISION });
    expect(Object.keys(scelle)).to.deep.equal(cles);
    expect([scelle.reason, scelle.held, scelle.approval]).to.deep.equal([null, true, DECISION]);
    const deja = A.messageAcquitter({ remise_id: "apr-1192/2", ticket: "apr-1192", result: "refuse", reason: "ticket_deja_decide", seq: 3, hash: scelle.hash, at: DECISION.at, decision: "approuve", approval: DECISION });
    expect([deja.reason, deja.seq, deja.held, deja.approval]).to.deep.equal(["ticket_deja_decide", 3, null, DECISION]);
    const refuse = A.messageAcquitter({ remise_id: "apr-1192/3", ticket: "apr-1192", result: "refuse", reason: "auto_approbation" });
    expect(Object.values(refuse).slice(4)).to.deep.equal([null, null, null, null, null, null]);
    const temporaire = A.messageAcquitter({ remise_id: "apr-1192/4", ticket: "apr-1192", result: "temporaire", reason: "mode_degrade" });
    expect([temporaire.result, temporaire.reason, temporaire.seq]).to.deep.equal(["temporaire", "mode_degrade", null]);
    expect(() => A.messageAcquitter({ remise_id: "apr-1192/5", ticket: "apr-1192", result: "scelle", seq: 3, hash: scelle.hash, at: DECISION.at, decision: "approuve", approval: DECISION })).to.throw(); // held manquant
    expect(() => A.messageAcquitter({ remise_id: "apr-1191/1", ticket: "apr-1192", result: "temporaire", reason: "mode_degrade" })).to.throw();
    expect(() => A.messageAcquitter({ remise_id: "apr-1192/1", ticket: "apr-1192", result: "inconnu" })).to.throw();
  });

  it("EX-7.20 : consommer après l'événement executee qui porte l'approbation ; à la reprise, seulement dans le délai de reconnaissance", function () {
    const ev = { ...RELAYE, hash: "0x" + "cd".repeat(32) };
    expect(A.messageConsommer(ev)).to.deep.equal({ ticket: "apr-1192", seq: 4, hash: ev.hash });
    const at = J.msHorodatage(DECISION.at);
    expect(A.aReconsommer([ev, RETENUE], at + E_CT2 - 1, E_CT2)).to.deep.equal([{ ticket: "apr-1192", seq: 4, hash: ev.hash }]);
    expect(A.aReconsommer([ev], at + E_CT2, E_CT2)).to.deep.equal([]);
    expect(A.aReconsommer([ev], at + 1000, () => 500, { versionRetenue: () => "2026-11-01" })).to.deep.equal([]);
    expect(() => A.messageConsommer(RETENUE)).to.throw();
    // Une continuation MRTR hérite de l'approbation (EX-4.21) : seul le premier executee du ticket donne consommer.
    const suite = { ...RELAYE, seq: 6, hash: "0x" + "ef".repeat(32) };
    expect(A.aReconsommer([suite, ev], at + 1, E_CT2)).to.deep.equal([{ ticket: "apr-1192", seq: 4, hash: ev.hash }]);
    // Issue d'un envoi : consomme, clos (consommation tardive, T22), requete_invalide, ticket_inconnu : final ; sans réponse : nouvel essai.
    expect(A.issueConsommer({ reponse: { ticket: "apr-1192", state: "consomme" } })).to.equal("final");
    expect(A.issueConsommer({ reponse: { ticket: "apr-1192", state: "clos" } })).to.equal("final");
    expect(A.issueConsommer({ erreur: "requete_invalide" })).to.equal("final");
    expect(A.issueConsommer({ erreur: "ticket_inconnu" })).to.equal("final");
    expect(A.issueConsommer({})).to.equal("reessayer");
    expect(A.issueConsommer({ erreur: "non_pret" })).to.equal("reessayer");
  });

  it("EX-7.22 : MAC de relais HMAC-SHA-256 sur le domaine noortrace/relais/v0, 0x00 et le JCS intégral des arguments en clair ; clé d'au moins 32 octets", function () {
    // Valeur fixe, calculée indépendamment (node:crypto sur les octets écrits à la main).
    expect(CLE_MAC.toString("hex")).to.equal("b8c84c5b259732a5e72ae857b030044b22ca8b50b9366307f08845806ca56b5b");
    expect(A.macRelais(CLE_MAC, ARGS_CLAIR)).to.equal("0x1b64be7f0528770eae7ed7d11f193c14ef684bb9898a5402a3c83e64ba4276f6");
    // L'ordre des membres et les blancs n'entrent pas (JCS intégral) ; une autre valeur ou une autre clé change le MAC.
    expect(A.macRelais(CLE_MAC, { beneficiary_iban: "CH9300762011623852957", currency: "CHF", amount: "7400.00", claim_id: "2026-77812" })).to.equal(A.macRelais(CLE_MAC, ARGS_CLAIR));
    expect(A.macRelais(CLE_MAC, { ...ARGS_CLAIR, beneficiary_iban: "CH5604835012345678009" })).to.not.equal(A.macRelais(CLE_MAC, ARGS_CLAIR));
    const autre = Buffer.from(CLE_MAC);
    autre[0] ^= 1;
    expect(A.macRelais(autre, ARGS_CLAIR)).to.not.equal(A.macRelais(CLE_MAC, ARGS_CLAIR));
    expect(() => A.macRelais(CLE_MAC.subarray(0, 31), ARGS_CLAIR)).to.throw(/32 octets/);
    expect(A.LONGUEUR_CLE_MIN).to.equal(32);
  });

  it("EX-7.21 : RL-1 à RL-4 dans l'ordre ; un échec par vérification, chaque paire voisine en échec, run_id libre, borne exacte de RL-4", function () {
    const mac = A.macRelais(CLE_MAC, ARGS_CLAIR);
    const maintenant = J.msHorodatage(RELAYE.ts);
    const base = () => ({ reponse: { approval: C.copieJSON(DECISION) }, decisionScellee: C.copieJSON(DECISION), retenue: C.copieJSON(RETENUE), appel: { execution: { tool: RELAYE.execution.tool, arguments: C.copieJSON(RELAYE.execution.arguments) }, delegation: C.copieJSON(RELAYE.delegation) }, macRetenue: mac, macAppel: mac, executees: [], intentionsOuvertes: [], relaisEnCours: [], maintenantMs: maintenant, expireAfterMs: E_CT2 });
    expect(A.VERIFICATIONS_RELAIS).to.deep.equal(["RL-1", "RL-2", "RL-3", "RL-4"]);
    expect(A.verifierRelais(base())).to.equal(null);
    // Requête retenue relayée après le scellement (EX-4.50) : pas de réponse d'evaluer.
    expect(A.verifierRelais({ ...base(), reponse: null })).to.equal(null);
    // run_id déclaratif : jamais comparé.
    expect(A.verifierRelais({ ...base(), appel: { ...base().appel, delegation: { ...RELAYE.delegation, run_id: "autre" } } })).to.equal(null);
    const echec = (modif) => {
      const o = base();
      modif(o);
      return A.verifierRelais(o)?.check ?? null;
    };
    // RL-1.
    expect(echec((o) => (o.decisionScellee = null))).to.equal("RL-1");
    expect(echec((o) => (o.decisionScellee.decision = "refuse"))).to.equal("RL-1");
    expect(echec((o) => (o.reponse.approval.reason = "autre"))).to.equal("RL-1");
    // RL-2 : outil, délégation, pièce, MAC, retenue.
    expect(echec((o) => (o.appel.execution.tool = "sap.payments.cancel"))).to.equal("RL-2");
    expect(echec((o) => (o.appel.delegation.launched_by = "autre"))).to.equal("RL-2");
    expect(echec((o) => (o.appel.delegation.on_behalf_of = null))).to.equal("RL-2");
    expect(echec((o) => (o.appel.delegation.scope = "sinistres:lecture"))).to.equal("RL-2");
    expect(echec((o) => (o.appel.execution.arguments.sha256 = "0x" + "00".repeat(32)))).to.equal("RL-2");
    expect(echec((o) => (o.appel.execution.arguments.redacted = false))).to.equal("RL-2");
    expect(echec((o) => (o.macAppel = A.macRelais(CLE_MAC, { ...ARGS_CLAIR, beneficiary_iban: "CH5604835012345678009" })))).to.equal("RL-2");
    expect(echec((o) => (o.macRetenue = null))).to.equal("RL-2");
    expect(echec((o) => (o.retenue = null))).to.equal("RL-2");
    expect(echec((o) => (o.retenue.hash = "0x" + "11".repeat(32)))).to.equal("RL-2");
    // RL-3 : l'approbation a déjà servi.
    expect(echec((o) => o.executees.push({ execution: { status: "executee" }, approval: { ticket: "apr-1192" } }))).to.equal("RL-3");
    expect(echec((o) => o.intentionsOuvertes.push("apr-1192"))).to.equal("RL-3");
    expect(echec((o) => o.relaisEnCours.push("apr-1192"))).to.equal("RL-3");
    expect(echec((o) => o.executees.push({ execution: { status: "executee" }, approval: { ticket: "apr-1191" } }))).to.equal(null);
    // RL-4 : strictement avant approval.at + E (E de la version de la retenue), avec la marge du délai de l'outil.
    const fin = J.msHorodatage(DECISION.at) + E_CT2;
    expect(echec((o) => (o.maintenantMs = fin - 1))).to.equal(null);
    expect(echec((o) => (o.maintenantMs = fin))).to.equal("RL-4");
    expect(echec((o) => (o.expireAfterMs = (v) => (v === "2026-11-01" ? 100 : E_CT2)))).to.equal("RL-4");
    expect(echec((o) => { o.maintenantMs = fin - 120001; o.timeoutMs = 120000; })).to.equal(null);
    expect(echec((o) => { o.maintenantMs = fin - 120000; o.timeoutMs = 120000; })).to.equal("RL-4");
    // Paires voisines : la première vérification en échec l'emporte.
    expect(echec((o) => { o.decisionScellee = null; o.macAppel = "0x" + "00".repeat(32); })).to.equal("RL-1");
    expect(echec((o) => { o.appel.execution.tool = "x"; o.intentionsOuvertes.push("apr-1192"); })).to.equal("RL-2");
    expect(echec((o) => { o.relaisEnCours.push("apr-1192"); o.maintenantMs = fin; })).to.equal("RL-3");
    expect(A.verifierRelais({ ...base(), decisionScellee: null }).error).to.deep.equal(C.erreurEnregistreur("MODE_DEGRADE", { reason: "approbation" }));
  });

  it("EX-4.21, EX-7.21 : une continuation MRTR n'hérite de l'approbation qu'avec les mêmes arguments en clair (MAC), un requestState inscrit et non servi, dans le délai", function () {
    // Sous pii-v1, deux IBAN différents donnent la même pièce « arguments » : seule le MAC des arguments en clair les distingue.
    const P = C.chargerPolitique(JSON.parse(fs.readFileSync(path.join(SPEC, "vecteurs", "ct-2", "redaction", "politique-pii-v1.json"), "utf8")));
    const a = { claim_id: "SIN-2026-0042", amount: "4800.00", currency: "CHF", beneficiary_iban: "CH9300762011623852957" };
    const b = { ...a, beneficiary_iban: "CH6600762011623852958" };
    const pa = C.pieceArguments({ arguments: a }, { politique: P, outil: "sap__payments.create", alias: "sap" });
    const pb = C.pieceArguments({ arguments: b }, { politique: P, outil: "sap__payments.create", alias: "sap" });
    expect(pa.octets.toString()).to.equal('{"amount":"4800.00","beneficiary_iban":"[REDIGE:iban]","claim_id":"SIN-2026-0042","currency":"CHF"}');
    expect(pb.reference).to.deep.equal(pa.reference);
    const macA = A.macRelais(CLE_MAC, a);
    const macB = A.macRelais(CLE_MAC, b);
    expect(macA).to.not.equal(macB);
    // Héritage (appel sans ticket ou avec ticket) : même connexion, même nom, même MAC, requestState non servi.
    const enr = { host: "h-1", tool: "sap__payments.create", mac: macA, consomme: false };
    expect(A.heritageContinuation(enr, { host: "h-1", tool: "sap__payments.create", mac: macA })).to.deep.equal({ herite: true });
    expect(A.heritageContinuation(enr, { host: "h-1", tool: "sap__payments.create", mac: macB })).to.deep.equal({ herite: false, raison: "arguments_differents" });
    expect(A.heritageContinuation({ ...enr, consomme: true }, { host: "h-1", tool: "sap__payments.create", mac: macA })).to.deep.equal({ herite: false, raison: "request_state_deja_servi" });
    expect(A.heritageContinuation(null, { host: "h-1", tool: "sap__payments.create", mac: macA })).to.deep.equal({ herite: false, raison: "request_state_inconnu" });
    expect(A.heritageContinuation(enr, { host: "h-2", tool: "sap__payments.create", mac: macA }).herite).to.equal(false);
    // Ticket approuvé : RL-1, RL-2 complète, RL-3 en mode continuation, RL-4 ; le premier relais (executee) porte déjà l'approbation.
    const mac = A.macRelais(CLE_MAC, ARGS_CLAIR);
    const rs = "0x" + "5a".repeat(32);
    const base = () => ({ reponse: null, decisionScellee: C.copieJSON(DECISION), retenue: C.copieJSON(RETENUE), appel: { execution: { tool: RELAYE.execution.tool, arguments: C.copieJSON(RELAYE.execution.arguments) }, delegation: C.copieJSON(RELAYE.delegation) }, macRetenue: mac, macAppel: mac, executees: [RELAYE], intentionsOuvertes: [], relaisEnCours: [], maintenantMs: J.msHorodatage(RELAYE.ts) + 5000, timeoutMs: 120000, expireAfterMs: E_CT2, continuation: { requestState: rs, inscrites: [{ ticket: "apr-1192", request_state_sha256: rs }], consommees: [], enCours: [] } });
    expect(A.verifierRelais(base())).to.equal(null);
    expect(A.verifierRelais({ ...base(), continuation: null })?.check).to.equal("RL-3");
    expect(A.verifierRelais({ ...base(), macAppel: A.macRelais(CLE_MAC, { ...ARGS_CLAIR, beneficiary_iban: "CH5604835012345678009" }) })?.check).to.equal("RL-2");
    const c = base();
    c.continuation.consommees.push(rs);
    expect(A.verifierRelais(c)?.check).to.equal("RL-3");
    const d = base();
    d.continuation.enCours.push(rs);
    expect(A.verifierRelais(d)?.check).to.equal("RL-3");
    expect(A.verifierRelais({ ...base(), continuation: { ...base().continuation, requestState: "0x" + "5b".repeat(32) } })?.check).to.equal("RL-3");
    expect(A.verifierRelais({ ...base(), maintenantMs: J.msHorodatage(DECISION.at) + E_CT2 - 120000 })?.check).to.equal("RL-4");
    expect(A.verifierRelais({ ...base(), decisionScellee: { ...DECISION, decision: "refuse" } })?.check).to.equal("RL-1");
    // Lignes des fichiers des approbations (EX-12.23).
    expect(JSON.parse(A.ligneApprobations("continuation", { ticket: "apr-1192", seq: 4, hash: "0x" + "cd".repeat(32), request_state_sha256: rs }))).to.deep.equal({ kind: "continuation", ticket: "apr-1192", seq: 4, hash: "0x" + "cd".repeat(32), request_state_sha256: rs });
    expect(JSON.parse(A.ligneApprobations("continuation_consommee", { ticket: "apr-1192", request_state_sha256: rs }))).to.deep.equal({ kind: "continuation_consommee", ticket: "apr-1192", request_state_sha256: rs });
  });

  it("EX-9.4 : expiration par le noyau seul : échéance request_ts + E + timeout_ms, raison fixe, approver_set de la dernière remise, à défaut de la réponse nouveau", function () {
    const nouveau = { threshold: { required: 2, size: 3 }, members: A.trierAdresses([ADR(1), ADR(2), ADR(3)]), source: "jeu statique de la politique 2026-11-01" };
    const sansRemise = A.expirationParLeNoyau({ retenue: RETENUE, approverSetNouveau: nouveau, expireAfterMs: E_CT2, timeoutMs: 2000 });
    expect(sansRemise.instantMs).to.equal(J.msHorodatage(RETENUE.ts) + E_CT2 + 2000);
    expect(sansRemise.approval).to.deep.equal({ decision: "expire", ticket: "apr-1192", request_hash: RETENUE.hash, threshold: { required: 2, size: 3 }, approvers: [], signatures: [], reason: A.RAISON_EXPIRATION_NOYAU });
    expect(sansRemise.approver_set).to.deep.equal(nouveau);
    expect(A.RAISON_EXPIRATION_NOYAU).to.equal("expire par l'enregistreur, service d'approbation sans reponse");
    const remise = { remise_id: "apr-1192/1", ticket: "apr-1192", approval: { decision: "expire", ticket: "apr-1192", request_hash: RETENUE.hash, threshold: { required: 2, size: 2 }, approvers: [], signatures: [], reason: "echeance atteinte sans decision" }, approver_set: { threshold: { required: 2, size: 2 }, members: A.trierAdresses([ADR(1), ADR(2)]), source: "jeu statique de la politique 2026-11-01" } };
    const avecRemise = A.expirationParLeNoyau({ retenue: RETENUE, remises: [remise], approverSetNouveau: nouveau, expireAfterMs: () => 1000, timeoutMs: 2000 });
    expect([avecRemise.approval.threshold, avecRemise.approver_set, avecRemise.instantMs]).to.deep.equal([{ required: 2, size: 2 }, remise.approver_set, J.msHorodatage(RETENUE.ts) + 3000]);
    // Une remise refusée par SG-6 (seuil de la décision différent du jeu) : threshold toujours celui du jeu retenu (A-3 de CT-1).
    const sg6 = { ...remise, approval: { ...remise.approval, threshold: { required: 2, size: 4 } } };
    expect(A.expirationParLeNoyau({ retenue: RETENUE, remises: [sg6], approverSetNouveau: nouveau, expireAfterMs: E_CT2, timeoutMs: 2000 }).approval.threshold).to.deep.equal({ required: 2, size: 2 });
    // Un jeu inexploitable (size différent du nombre de membres, source hors d'EX-8.8, absent) : la remise précédente, sinon la réponse nouveau.
    const incoherent = { ...remise, approver_set: { ...remise.approver_set, threshold: { required: 2, size: 3 } } };
    const libre = { ...remise, approver_set: { ...remise.approver_set, source: "texte libre" } };
    const sansJeu = { ...remise, approver_set: null };
    for (const r of [incoherent, libre, sansJeu]) {
      const x = A.expirationParLeNoyau({ retenue: RETENUE, remises: [r], approverSetNouveau: nouveau, expireAfterMs: E_CT2, timeoutMs: 2000 });
      expect([x.approver_set, x.approval.threshold], JSON.stringify(r.approver_set)).to.deep.equal([nouveau, nouveau.threshold]);
    }
    expect(A.expirationParLeNoyau({ retenue: RETENUE, remises: [remise, libre], approverSetNouveau: nouveau, expireAfterMs: E_CT2, timeoutMs: 2000 }).approver_set).to.deep.equal(remise.approver_set);
    expect(A.jeuExploitable(nouveau)).to.equal(true);
    expect([incoherent, libre, sansJeu].map((r) => A.jeuExploitable(r.approver_set))).to.deep.equal([false, false, false]);
    expect(A.jeuExploitable({ ...nouveau, threshold: { required: 4, size: 3 } })).to.equal(false);
    expect(A.jeuExploitable({ ...nouveau, members: [nouveau.members[0], nouveau.members[0], nouveau.members[1]] })).to.equal(false);
    // L'écrivain pose at ; l'événement scellé est annoncé par expiration.
    const at = J.horodatage(sansRemise.instantMs + 5);
    const approval = A.approvalScelle(sansRemise.approval, at);
    expect(Object.keys(approval)).to.deep.equal(["decision", "ticket", "request_hash", "threshold", "approvers", "signatures", "at", "reason"]);
    const ev = { seq: 9, hash: "0x" + "ee".repeat(32), execution: { tool: "noortrace.approbation.decision" }, approval };
    expect(A.messageExpiration(ev)).to.deep.equal({ ticket: "apr-1192", seq: 9, hash: ev.hash, at, approval });
    expect(() => A.expirationParLeNoyau({ retenue: RETENUE, expireAfterMs: E_CT2, timeoutMs: 2000 })).to.throw();
  });

  it("EX-10.24 : motif d'une décision rédigé par les détecteurs de texte de toutes les règles, tronqué à 1 024 points de code ; null reste null ; budget dépassé → null", function () {
    const doc = { version: 0, name: "motifs-v1", pseudonym_key: null, named_patterns: { sinistre: { pattern: "\\b20[0-9]{2}-[0-9]{5}\\b" } }, rules: [
      { id: "iban-resultat", scopes: ["resultat"], tools: ["crm__x"], detectors: [{ type: "iban" }], action: { kind: "remplacer" } },
      { id: "courriel", scopes: ["arguments"], tools: "*", detectors: [{ type: "email" }, { type: "regex", name: "sinistre" }], action: { kind: "remplacer" } },
      { id: "champ", scopes: ["arguments"], tools: "*", path: "/iban", detectors: [{ type: "champ", label: "iban" }], action: { kind: "supprimer" } },
    ] };
    const P = C.chargerPolitique(doc);
    expect(A.redigerMotifDecision(P, "IBAN CH9300762011623852957 vérifié avec j.dupont@ch.example (sinistre 2026-77812)")).to.equal("IBAN [REDIGE:iban] vérifié avec [REDIGE:email] (sinistre [REDIGE:sinistre])");
    // Le path d'une règle n'est pas résolu : la chaîne du motif est la racine (EX-10.24).
    const avecPath = C.chargerPolitique({ version: 0, name: "path-v1", pseudonym_key: null, rules: [{ id: "iban-champ", scopes: ["arguments"], tools: ["sap__payments.create"], path: "/beneficiary_iban", detectors: [{ type: "iban" }], action: { kind: "remplacer" } }] });
    expect(A.redigerMotifDecision(avecPath, "Verse sur CH9300762011623852957")).to.equal("Verse sur [REDIGE:iban]");
    expect(A.redigerMotifDecision(P, null)).to.equal(null);
    expect(A.redigerMotifDecision(P, "Pièces validées")).to.equal("Pièces validées");
    const long = "a@b.example ".repeat(85).trimEnd();
    expect([...long].length).to.be.at.most(1024);
    const r = A.redigerMotifDecision(P, long);
    expect([...r].length).to.equal(1024);
    expect(r.startsWith("[REDIGE:email] [REDIGE:email]")).to.equal(true);
    // Budget (EX-10.23) : au-delà, le motif devient null ; la note ne porte aucune valeur.
    const lent = C.chargerPolitique({ version: 0, name: "lent-v1", pseudonym_key: null, named_patterns: { chiffres: { pattern: "[0-9]+$" } }, rules: [{ id: "chiffres", scopes: ["contexte"], tools: "*", detectors: [{ type: "regex", name: "chiffres" }], action: { kind: "remplacer" } }] });
    const notes = [];
    expect(A.redigerMotifDecision(lent, "1".repeat(80000) + "x", { budgetMs: 20, onDepassement: (n) => notes.push(n) })).to.equal(null);
    expect(notes).to.deep.equal([{ event: "redaction_budget_exceeded", operation: "valeur", scope: "motif", rule: "chiffres" }]);
  });

  it("EX-12.23 : lignes des fichiers des approbations et des MAC, relecture, approver_set de l'exportateur, fichier mac échu après request_ts + 2E", function () {
    const js = { threshold: { required: 2, size: 3 }, members: A.trierAdresses([ADR(1), ADR(2), ADR(3)]), source: "jeu statique de la politique 2026-11-01" };
    const js2 = { ...js, source: "jeu statique de la politique 2026-11-02" };
    const l1 = A.ligneApprobations("retenue", { ticket: "apr-1192", request_seq: 2, request_hash: RETENUE.hash, approver_set: js });
    expect(l1).to.equal(J.canonicaliserJCSIntegral({ kind: "retenue", ticket: "apr-1192", request_seq: 2, request_hash: RETENUE.hash, approver_set: js }) + "\n");
    const l2 = A.ligneApprobations("remise", { ticket: "apr-1192", remise_id: "apr-1192/1", decision: "approuve", approver_set: js2 });
    const l3 = A.ligneApprobations("decision", { ticket: "apr-1192", seq: 3, hash: "0x" + "aa".repeat(32), approver_set: js2 });
    expect(() => A.ligneApprobations("autre", {})).to.throw();
    expect(() => A.ligneApprobations("decision", { ticket: "apr-1192", seq: 3 })).to.throw();
    const mac = A.ligneMac({ ticket: "apr-1192", request_hash: RETENUE.hash, mac: A.macRelais(CLE_MAC, ARGS_CLAIR) });
    expect(JSON.parse(mac)).to.deep.equal({ mac: A.macRelais(CLE_MAC, ARGS_CLAIR), request_hash: RETENUE.hash, ticket: "apr-1192" });
    expect(() => A.ligneMac({ ticket: "apr-1192", request_hash: RETENUE.hash, mac: "0x00" })).to.throw();
    // Relecture : dernière ligne incomplète tronquée ; ligne illisible suivie d'autres : corruption.
    expect(A.lireFichierApprobations(l1 + l2 + l3)).to.deep.equal({ lignes: [JSON.parse(l1), JSON.parse(l2), JSON.parse(l3)], tronque: false });
    expect(A.lireFichierApprobations(l1 + l2 + l3.slice(0, 20)).tronque).to.equal(true);
    expect(() => A.lireFichierApprobations(l1 + "{illisible\n" + l3)).to.throw(C.ErreurModeDegrade);
    // Exportateur : la ligne decision ; sans elle (fichier incomplet), la dernière remise de même décision au jeu exploitable ; pour expire, la règle d'EX-9.4 (dernière remise au jeu exploitable, de toute décision, sinon la retenue).
    const lignes = A.lireFichierApprobations(l1 + l2 + l3).lignes;
    expect(A.approverSetDecision(lignes, { ticket: "apr-1192", decision: "approuve" })).to.deep.equal(js2);
    expect(A.approverSetDecision(lignes.slice(0, 2), { ticket: "apr-1192", decision: "approuve" })).to.deep.equal(js2);
    expect(A.approverSetDecision(lignes.slice(0, 2), { ticket: "apr-1192", decision: "expire" })).to.deep.equal(js2);
    expect(A.approverSetDecision(lignes.slice(0, 1), { ticket: "apr-1192", decision: "expire" })).to.deep.equal(js);
    const l4 = JSON.parse(A.ligneApprobations("remise", { ticket: "apr-1192", remise_id: "apr-1192/2", decision: "expire", approver_set: { ...js2, threshold: { required: 2, size: 4 } } }));
    expect(A.approverSetDecision([...lignes.slice(0, 2), l4], { ticket: "apr-1192", decision: "expire" })).to.deep.equal(js2);
    // Expiration par le noyau seul et exportateur donnent le même jeu (EX-9.4, EX-12.23).
    expect(A.approverSetDecision([...lignes.slice(0, 2), l4], { ticket: "apr-1192", decision: "expire" })).to.deep.equal(A.expirationParLeNoyau({ retenue: RETENUE, remises: [lignes[1], l4], approverSetNouveau: js, expireAfterMs: E_CT2, timeoutMs: 2000 }).approver_set);
    expect(A.approverSetDecision(lignes, { ticket: "apr-9999", decision: "approuve" })).to.equal(null);
    // Ligne de contrôle de la clé du MAC de relais (EX-7.22, 13.4) : la même clé redonne la même ligne ; une autre clé est détectée.
    const controle = A.ligneMacControle(CLE_MAC);
    expect(JSON.parse(controle)).to.deep.equal({ kind: "controle", mac: A.macRelais(CLE_MAC, "controle") });
    expect(A.controleMacConforme([JSON.parse(controle), JSON.parse(mac)], CLE_MAC)).to.equal(true);
    const autre = Buffer.from(CLE_MAC);
    autre[31] ^= 1;
    expect(A.controleMacConforme([JSON.parse(controle)], autre)).to.equal(false);
    expect(A.controleMacConforme([JSON.parse(mac)], CLE_MAC)).to.equal(false);
    // Fichier mac : échu quand toutes ses lignes ont dépassé request_ts + 2E.
    const ts = J.msHorodatage(RETENUE.ts);
    const lm = [JSON.parse(mac)];
    expect(A.fichierMacEchu(lm, { requestTs: () => RETENUE.ts, maintenantMs: ts + 2 * E_CT2 - 1, expireAfterMs: E_CT2 })).to.equal(false);
    expect(A.fichierMacEchu(lm, { requestTs: () => RETENUE.ts, maintenantMs: ts + 2 * E_CT2, expireAfterMs: E_CT2 })).to.equal(true);
  });

  it("SG-7 (CT-2 EX-7.5) : une adresse déclarée du demandeur parmi les approbateurs, sous self_approval interdite, refuse approuve et refuse ; permise, ou un autre demandeur, scelle", function () {
    const c = lire("decisions", "invalides", "sg7-auto-approbation.json");
    expect(A.verifierRemise(c.remise, c.context, { schemas: SCHEMAS })).to.deep.equal({ result: "refuse", reason: "auto_approbation", check: "SG-7" });
    expect(A.verifierRemise(c.remise, { ...c.context, separation: { ...c.context.separation, self_approval: "permise" } }, { schemas: SCHEMAS }).result).to.equal("scelle");
    expect(A.verifierRemise(c.remise, { ...c.context, retained: c.context.retained.map((x) => ({ ...x, launched_by: "agent-nuit" })) }, { schemas: SCHEMAS }).result).to.equal("scelle");
    // Comparaison des adresses sans égard à la casse (adresses de separation.identities en majuscules).
    const majuscules = { ...c.context.separation, identities: c.context.separation.identities.map((e) => ({ ...e, addresses: e.addresses.map((x) => "0x" + x.slice(2).toUpperCase()) })) };
    expect(A.verifierRemise(c.remise, { ...c.context, separation: majuscules }, { schemas: SCHEMAS }).reason).to.equal("auto_approbation");
    const r = lire("decisions", "invalides", "sg7-refus-par-le-demandeur.json");
    expect([r.remise.approval.decision, A.verifierRemise(r.remise, r.context, { schemas: SCHEMAS }).reason]).to.deep.equal(["refuse", "auto_approbation"]);
    expect(A.VERIFICATIONS_REMISE).to.deep.equal(["SG-1", "SG-2", "SG-3", "SG-4", "SG-5", "SG-6", "SG-7"]);
    // Le contexte doit porter la separation et le launched_by des retenue.
    const { separation, ...sansSeparation } = c.context;
    expect(() => A.verifierRemise(c.remise, sansSeparation, { schemas: SCHEMAS })).to.throw(/SG-7/);
  });

  it("CT-3 EX-4.14 : une liste blanche (egal ou dans sous un nombre impair de none) n'est pas signalée comme liste d'exclusion", function () {
    const regle = (nom, when) => ({ name: nom, tools: ["pay__virement"], when, level: "automatique", decision: "refuse", contest_ms: null, window: null });
    const P = { version: 0, default: { name: "defaut", level: "automatique", decision: "autorise", contest_ms: null }, rules: [regle("blanche", { none: [{ path: "/arguments/pays", op: "dans", value: ["CH"] }] }), regle("double", { none: [{ none: [{ path: "/arguments/pays", op: "egal", value: "FR" }] }] }), regle("blanche-egal", { none: [{ path: "/arguments/currency", op: "egal", value: "CHF" }] }), regle("exclusion", { any: [{ path: "/arguments/currency", op: "egal", value: "EUR" }] })], approver_set: { source: "statique", threshold: { required: 1, size: 1 }, members: [ADR(1)] }, separation: { self_approval: "interdite", identities: [] } };
    const av = A.avertissementsPolitique(P);
    expect(av.some((x) => x.startsWith("/rules/0/when"))).to.equal(false);
    expect(av.some((x) => x.startsWith("/rules/1/when/none/0/none/0 : liste d'exclusion (egal)"))).to.equal(true);
    expect(av.some((x) => x.startsWith("/rules/2/when"))).to.equal(false);
    expect(av.some((x) => x.startsWith("/rules/3/when/any/0 : liste d'exclusion (egal)"))).to.equal(true);
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 : génération déterministe des vecteurs (EX-A.1, EX-A.2, EX-A.3)", function () {
  this.timeout(300_000);

  function lister(racine) {
    const out = [];
    const parcourir = (rel) => {
      for (const e of fs.readdirSync(path.join(racine, rel), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
        const r = path.join(rel, e.name);
        if (e.isDirectory()) {
          if (!ENTREES_TOLEREES.includes(r)) parcourir(r);
        } else out.push(r);
      }
    };
    parcourir("");
    return out;
  }

  it("deux générations dans des répertoires vides donnent les mêmes octets, ceux de spec/vecteurs/ct-3 ; verificateur-independant/ et confrontation/ sont conservés", function () {
    const a = tmp("noortrace-ct3-a-");
    const b = tmp("noortrace-ct3-b-");
    try {
      fs.mkdirSync(path.join(b, "verificateur-independant"));
      fs.writeFileSync(path.join(b, "verificateur-independant", "temoin.txt"), "conservé\n");
      fs.mkdirSync(path.join(b, "confrontation"));
      fs.writeFileSync(path.join(b, "confrontation", "temoin.txt"), "conservé\n");
      fs.mkdirSync(path.join(b, "tickets"));
      fs.writeFileSync(path.join(b, "tickets", "trace-perimee.json"), "{}\n");
      genererCt3({ racine: a });
      genererCt3({ racine: b });
      expect(fs.readFileSync(path.join(b, "verificateur-independant", "temoin.txt"), "utf8")).to.equal("conservé\n");
      expect(fs.readFileSync(path.join(b, "confrontation", "temoin.txt"), "utf8")).to.equal("conservé\n");
      expect(fs.existsSync(path.join(b, "tickets", "trace-perimee.json"))).to.equal(false);
      const fa = lister(a);
      expect(fa).to.deep.equal(lister(b));
      expect(fa).to.deep.equal(lister(CT3));
      expect([...new Set(fa.map((f) => f.split(path.sep)[0]))].sort()).to.deep.equal([...ENTREES_GENEREES].sort());
      for (const f of fa) {
        const octets = fs.readFileSync(path.join(a, f));
        expect(octets.equals(fs.readFileSync(path.join(b, f))), f).to.equal(true);
        expect(octets.equals(fs.readFileSync(path.join(CT3, f))), `${f} diffère de spec/vecteurs/ct-3`).to.equal(true);
      }
    } finally {
      fs.rmSync(a, { recursive: true, force: true });
      fs.rmSync(b, { recursive: true, force: true });
    }
  });

  it("EX-A.1 : une racine qui porte une entrée que le générateur n'écrit pas est refusée sans rien effacer ; --sortie sans répertoire est refusé", function () {
    const c = tmp("noortrace-ct3-c-");
    try {
      fs.writeFileSync(path.join(c, "notes.txt"), "à garder\n");
      fs.mkdirSync(path.join(c, "tickets"));
      fs.writeFileSync(path.join(c, "tickets", "x.json"), "{}\n");
      expect(() => genererCt3({ racine: c })).to.throw(/notes\.txt/);
      expect(fs.readFileSync(path.join(c, "notes.txt"), "utf8")).to.equal("à garder\n");
      expect(fs.existsSync(path.join(c, "tickets", "x.json"))).to.equal(true);
      const r = spawnSync(process.execPath, [path.join(PROJECT_ROOT, "scripts", "vecteurs", "generer-ct3.mjs"), "--sortie"], { encoding: "utf8" });
      expect(r.status).to.equal(2);
      expect(r.stderr).to.include("--sortie demande un répertoire");
    } finally {
      fs.rmSync(c, { recursive: true, force: true });
    }
  });

  it("INDEX.md dit qu'il est produit par le générateur et ne doit pas être édité ; les JSON sont écrits comme ceux de CT-1", function () {
    const index = fs.readFileSync(path.join(CT3, "INDEX.md"), "utf8");
    expect(index.split("\n")[2]).to.match(/^Produit par `scripts\/vecteurs\/generer-ct3\.mjs` .*ne pas l'éditer à la main/);
    for (const f of lister(CT3).filter((x) => x.endsWith(".json"))) {
      const texte = fs.readFileSync(path.join(CT3, f), "utf8");
      expect(texte, f).to.equal(JSON.stringify(JSON.parse(texte), null, 2) + "\n");
    }
  });
});

// ---------------------------------------------------------------------------
describe("CT-3 révision 0.8, CT-2 révision 0.11 : policy_version, policy_sha256 et approval_sha256 dans la réponse evaluer (étape 8, décision du porteur du 14 novembre 2026 et son addendum)", function () {
  this.timeout(120_000);
  const V2 = CONSTANTES.policy_versions[1];
  const EMP = (v) => A.empreinteSynthetique(v);
  const VERSIONS = { [V1]: DETENUE(V1), [V2]: DETENUE(V2) };
  /** Condensé de l'approval d'autres règles (règle par défaut autorise) : un charger pré-enregistré avec des règles permissives (addendum de la décision du porteur du 14 novembre 2026). */
  const APPROVAL_AUTRES = A.condenseApproval(A.approvalCharger({ ...A.politiqueTrace(PARAMETRES_TRACE), default: { name: "defaut : autorise", description: null, level: "automatique", decision: "autorise", contest_ms: null } }, { expire_after_ms: E }));
  const JEU2 = { threshold: { required: 2, size: 3 }, members: A.trierAdresses([ADR(1), ADR(2), ADR(3)]), source: `jeu statique de la politique ${V2}` };
  /** Une réponse evaluer rendue sous V2 (évaluation sans ticket par défaut), complétée ou remplacée par `o`. */
  const rep = (o = {}) => ({ rule: "paiement > 5000 CHF", decision: "a_approuver", ticket: null, ticket_state: null, approval: null, approver_set: null, ...EPINGLAGE(V2), ...o });
  /** Contexte du noyau : V1 et V2 détenues, requête sous V2, pas de ticket rapproché par défaut. */
  const ctx = (o = {}) => ({ versions: VERSIONS, versionRequete: V2, versionRetenue: null, ...o });
  const DEGRADE = C.erreurEnregistreur("MODE_DEGRADE", { reason: "approbation" });
  const traces = Object.fromEntries(fichiers("tickets").map((f) => [f, lire("tickets", f)]));

  it("empreinteSynthetique : SHA-256 de l'étiquette « ensemble de politique <version> », l'empreinte que le noyau des traces déclare au charger (A.6) ; condenseApproval : SHA-256 du JCS du membre approval (12.2) ; approvalTrace : politique sans règle, défaut revue, jeu et séparation de la trace", function () {
    expect(EMP(V1)).to.equal(J.sha256(Buffer.from(`ensemble de politique ${V1}`, "utf8")));
    expect(EMP(V1)).to.match(/^0x[0-9a-f]{64}$/);
    expect(EMP(V1)).to.not.equal(EMP(V2));
    const approval = A.approvalTrace(PARAMETRES_TRACE);
    expect(Object.keys(approval)).to.deep.equal(["rules", "mode", "hold_timeout_ms", "expire_after_ms", "timeout_ms"]);
    expect([approval.mode, approval.expire_after_ms, approval.rules.rules, approval.rules.approver_set, approval.rules.separation]).to.deep.equal(["erreur", E, [], PARAMETRES_TRACE.approver_set, PARAMETRES_TRACE.separation]);
    expect(A.erreursPolitique(approval.rules, { schemas: SCHEMAS, environment: "developpement", expire_after_ms: E })).to.deep.equal([]);
    expect(A.condenseApproval(approval)).to.equal(J.sha256(Buffer.from(J.canonicaliserJCSIntegral(approval), "utf8")));
    // L'ordre des membres n'entre pas dans le condensé (JCS) ; une autre valeur, si.
    expect(A.condenseApproval(Object.fromEntries(Object.entries(approval).reverse()))).to.equal(APPROVAL_SHA);
    expect(A.condenseApproval({ ...approval, mode: "retenir" })).to.not.equal(APPROVAL_SHA);
    expect(() => A.condenseApproval(null)).to.throw();
  });

  it("CT-2 EX-7.16 (politiqueEpinglee) : version détenue, empreinte égale à celle du charger, version de la requête sans ticket rapproché, version de la retenue pour un ticket rapproché", function () {
    expect(A.politiqueEpinglee(rep(), ctx())).to.equal(true);
    // Empreinte autre que celle du charger de la version (celle d'une autre version, ou quelconque).
    expect(A.politiqueEpinglee(rep({ policy_sha256: EMP(V1) }), ctx())).to.equal(false);
    expect(A.politiqueEpinglee(rep({ policy_sha256: "0x" + "00".repeat(32) }), ctx())).to.equal(false);
    // Version inconnue du noyau, même avec l'empreinte synthétique « correcte » pour elle.
    expect(A.politiqueEpinglee(rep({ policy_version: "vecteurs-ct3-9", policy_sha256: EMP("vecteurs-ct3-9") }), ctx())).to.equal(false);
    // approval_sha256 d'autres règles que celles envoyées au charger de V2 : non épinglée (addendum).
    expect(A.politiqueEpinglee(rep({ approval_sha256: APPROVAL_AUTRES }), ctx())).to.equal(false);
    // Version détenue mais autre que celle de la requête, sans ticket rapproché.
    expect(A.politiqueEpinglee(rep({ ...EPINGLAGE(V1) }), ctx())).to.equal(false);
    // Ticket nouveau : la version de la requête, même si une retenue d'une autre version existe.
    const nouveau = rep({ ticket: "apr-0002", ticket_state: "nouveau", approver_set: JEU2 });
    expect(A.politiqueEpinglee(nouveau, ctx({ versionRetenue: V1 }))).to.equal(true);
    expect(A.politiqueEpinglee({ ...nouveau, ...EPINGLAGE(V1) }, ctx({ versionRetenue: V1 }))).to.equal(false);
    // Ticket rapproché (en_attente) créé sous V1, requête sous V2 : la version du ticket est attendue ; celle de la requête est refusée.
    const attente = rep({ ticket: "apr-0001", ticket_state: "en_attente", ...EPINGLAGE(V1) });
    expect(A.politiqueEpinglee(attente, ctx({ versionRetenue: V1 }))).to.equal(true);
    expect(A.politiqueEpinglee({ ...attente, ...EPINGLAGE(V2) }, ctx({ versionRetenue: V1 }))).to.equal(false);
    expect(A.politiqueEpinglee(attente, ctx({ versionRetenue: null }))).to.equal(false);
    // Les versions détenues peuvent être une Map ; __proto__ n'est jamais une version détenue ; le contexte est obligatoire.
    expect(A.politiqueEpinglee(rep(), ctx({ versions: new Map(Object.entries(VERSIONS)) }))).to.equal(true);
    expect(A.politiqueEpinglee(rep({ policy_version: "__proto__", policy_sha256: EMP("__proto__") }), ctx())).to.equal(false);
    expect(A.politiqueEpinglee(rep({ policy_version: "constructor", policy_sha256: EMP("constructor") }), ctx())).to.equal(false);
    expect(() => A.politiqueEpinglee(rep(), {})).to.throw(/contexte/);
  });

  it("CT-2 EX-7.15 (révision 0.8) : tant que le charger de la version épinglée n'a pas réussi, le service est indisponible pour toute écriture et tout outil susceptible (-31010, approval_charger_refuse) ; en observation, relais marqué inconnu", function () {
    const sansV2 = ctx({ versions: { [V1]: DETENUE(V1) } });
    const attendu = { action: "erreur", error: DEGRADE, consigner: "approval_charger_refuse", raison: "charger_non_reussi" };
    expect(A.LIGNE_CHARGER_REFUSE).to.equal("approval_charger_refuse");
    expect(A.indisponibiliteCharger(sansV2)).to.deep.equal(attendu);
    expect(A.indisponibiliteCharger(ctx())).to.equal(null);
    // La réponse, même parfaite, n'est pas regardée : rien n'est évalué sous une version dont le charger n'a pas réussi.
    const parfaite = rep({ decision: "autorise", rule: null });
    expect(A.actionMandataire(parfaite, { politique: sansV2 })).to.deep.equal(attendu);
    expect(A.actionMandataire(parfaite, { mode: "retenir", politique: sansV2 })).to.deep.equal(attendu);
    expect(A.resultatDebutAppel(parfaite, { call: "c-1", politique: sansV2 })).to.deep.equal({ error: DEGRADE, consigner: "approval_charger_refuse", raison: "charger_non_reussi" });
    const obs = A.actionMandataire(parfaite, { mode: "observation", politique: sansV2 });
    expect(obs).to.include({ action: "relayer", would: "inconnu", consigner: "approval_charger_refuse" });
    expect(obs.policy.rule).to.equal("evaluation impossible [observation inconnu]");
    // Un charger qui a réussi (réponse conforme) rend la version détenue : la même réponse est relayée.
    expect(A.actionMandataire(parfaite, { politique: ctx() })).to.deep.equal({ action: "relayer", approval: null });
    // Réponse de charger conforme : exactement les quatre membres, version et empreinte envoyées, condensé égal au sien.
    const attendue = { policy_version: V2, policy_sha256: EMP(V2), approval_sha256: APPROVAL_SHA };
    expect(A.reponseChargerConforme({ ...attendue, approval_candidates: ["sap.payments.create"] }, attendue)).to.equal(true);
    expect(A.reponseChargerConforme({ ...attendue, approval_candidates: [] }, attendue)).to.equal(true);
    for (const r of [{ ...attendue, approval_candidates: ["x"], approval_sha256: APPROVAL_AUTRES }, { ...attendue, approval_candidates: ["x"], policy_sha256: EMP(V1) }, { ...attendue, approval_candidates: ["x"], policy_version: V1 }, { policy_version: V2, policy_sha256: EMP(V2), approval_candidates: [] }, { ...attendue, approval_candidates: "x" }, { ...attendue, approval_candidates: [1] }, { ...attendue, approval_candidates: [], extra: 1 }, null]) expect(A.reponseChargerConforme(r, attendue), JSON.stringify(r)).to.equal(false);
  });

  it("CT-2 EX-7.16 : les cinq réponses de la révision sont invalides, raison politique_non_epinglee ; -31010 raison approbation, approval_response_invalid consigné, jamais un relais, en mode erreur comme en mode retenir et pour le SDK", function () {
    expect(A.RAISON_POLITIQUE_NON_EPINGLEE).to.equal("politique_non_epinglee");
    const politique = ctx({ versionRetenue: V1 });
    const { policy_sha256: _sans, ...huit } = rep({ decision: "autorise", rule: null });
    const { approval_sha256: _sansCondense, ...huitSansCondense } = rep({ decision: "autorise", rule: null });
    const cas = {
      "huit membres (policy_sha256 absent)": huit,
      "huit membres (approval_sha256 absent)": huitSansCondense,
      "empreinte autre que celle du charger": rep({ decision: "autorise", rule: null, policy_sha256: EMP(V1) }),
      "version inconnue": rep({ decision: "autorise", rule: null, policy_version: "vecteurs-ct3-9", policy_sha256: EMP("vecteurs-ct3-9") }),
      "version de la requête au lieu de celle du ticket rapproché": rep({ ticket: "apr-0001", ticket_state: "en_attente" }),
      "approval_sha256 d'autres règles": rep({ decision: "autorise", rule: null, approval_sha256: APPROVAL_AUTRES }),
    };
    for (const [nom, r] of Object.entries(cas)) {
      expect(A.raisonReponseInvalide(r, { politique }), nom).to.equal("politique_non_epinglee");
      expect(A.reponseEvaluerApplicable(r, { politique }), nom).to.equal(false);
      expect(A.actionMandataire(r, { politique }), nom).to.deep.equal({ action: "erreur", error: DEGRADE, consigner: "approval_response_invalid", raison: "politique_non_epinglee" });
      expect(A.actionMandataire(r, { mode: "retenir", politique }), nom).to.deep.equal({ action: "erreur", error: DEGRADE, consigner: "approval_response_invalid", raison: "politique_non_epinglee" });
      expect(A.resultatDebutAppel(r, { call: "c-1", politique }), nom).to.deep.equal({ error: DEGRADE, consigner: "approval_response_invalid", raison: "politique_non_epinglee" });
    }
    // Les mêmes réponses sous la politique épinglée passent : relais, signal, ticket rapproché sous la version de sa retenue.
    expect(A.actionMandataire(rep({ decision: "autorise", rule: null }), { politique })).to.deep.equal({ action: "relayer", approval: null });
    expect(A.actionMandataire(rep({ ticket: "apr-0001", ticket_state: "en_attente", ...EPINGLAGE(V1) }), { politique }).action).to.equal("resultat");
    expect(A.raisonReponseInvalide(rep({ decision: "autorise", rule: null }), { politique })).to.equal(null);
    // Hors des combinaisons d'EX-12.6 : forme ; le couple est jugé après la forme des six autres membres.
    expect(A.raisonReponseInvalide(rep(), { politique })).to.equal("forme");
    expect(A.raisonReponseInvalide({ ...rep({ decision: "autorise", rule: null }), approver_set: undefined }, { politique })).to.equal("forme");
    // Le contexte de politique est obligatoire : la référence ne juge jamais une réponse sans lui.
    for (const f of [() => A.reponseEvaluerApplicable(rep({ decision: "autorise", rule: null })), () => A.actionMandataire(rep({ decision: "autorise", rule: null })), () => A.resultatDebutAppel(rep({ decision: "autorise", rule: null }), { call: "c" }), () => A.raisonReponseInvalide(rep())]) expect(f).to.throw(/politique/);
  });

  it("service de référence : chaque réponse evaluer recopie la version et l'empreinte du charger ; évaluation et nouveau : la requête ; ticket rapproché : la version du ticket, aussi après le chargement d'une autre version ; l'état persisté les garde (TK-12)", function () {
    const parametres = { expire_after_ms: E, approver_set: { source: "statique", chain_id: null, registry: null, set: null, members: [ADR(1), ADR(2), ADR(3)], threshold: { required: 2, size: 3 } }, separation: { self_approval: "interdite", identities: [] } };
    const s = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, parametres });
    const EV = { rule: "r", decision: "a_approuver", contest_ms: 0, opening: null };
    const CONDENSE = A.condenseApproval(A.approvalTrace(parametres));
    const r1 = s.traiter({ kind: "evaluer", at: T("09:00:00.000"), data: { request: demande("t", { a: 1 }), evaluation: EV } });
    expect(Object.keys(r1.response)).to.deep.equal(["rule", "decision", "ticket", "ticket_state", "approval", "approver_set", "policy_version", "policy_sha256", "approval_sha256"]);
    expect([r1.response.ticket_state, r1.response.policy_version, r1.response.policy_sha256, r1.response.approval_sha256]).to.deep.equal(["nouveau", V1, EMP(V1), CONDENSE]);
    const r0 = s.traiter({ kind: "evaluer", at: T("09:00:01.000"), data: { request: demande("u", {}), evaluation: { rule: "r", decision: "autorise", contest_ms: null, opening: null } } });
    expect([r0.response.ticket, r0.response.policy_version, r0.response.policy_sha256]).to.deep.equal([null, V1, EMP(V1)]);
    // Chargement de V2 (trace) : la ré-émission du ticket créé sous V1 garde le couple de V1 ; une demande sous V2 porte V2.
    expect(s.traiter({ kind: "charger", at: T("09:01:00.000"), data: { policy_version: V2 } }).response).to.deep.equal({ policy_version: V2 });
    const r2 = s.traiter({ kind: "evaluer", at: T("09:02:00.000"), data: { request: demande("t", { a: 1 }), evaluation: EV } });
    expect([r2.response.ticket, r2.response.ticket_state, r2.response.policy_version, r2.response.policy_sha256]).to.deep.equal(["apr-0001", "nouveau", V1, EMP(V1)]);
    const r3 = s.traiter({ kind: "evaluer", at: T("09:03:00.000"), data: { request: demande("t", { a: 1 }, { version: V2 }), evaluation: EV } });
    expect([r3.response.ticket, r3.response.policy_version, r3.response.policy_sha256]).to.deep.equal(["apr-0002", V2, EMP(V2)]);
    // Un appel en cours évalué sous V1 après le chargement de V2 (CT-2 EX-15.5) : la réponse porte V1, la version de la requête, non la version en vigueur.
    const r5 = s.traiter({ kind: "evaluer", at: T("09:03:30.000"), data: { request: demande("w", { b: 2 }, { version: V1 }), evaluation: { rule: "r", decision: "autorise", contest_ms: null, opening: null } } });
    expect([r5.response.ticket, r5.response.policy_version, r5.response.policy_sha256]).to.deep.equal([null, V1, EMP(V1)]);
    expect(s.vigueur).to.equal(V2);
    for (const r of [r0, r1, r2, r3, r5]) {
      expect(A.combinaisonAdmise(r.response)).to.equal(true);
      expect(r.response.approval_sha256).to.equal(CONDENSE);
    }
    // TK-12 : repris de son état persisté, le service rend le même couple.
    const repris = A.ServiceApprobation.restaurer(s.instantane());
    expect(repris.traiter({ kind: "evaluer", at: T("09:04:00.000"), data: { request: demande("t", { a: 1 }, { version: V2 }), evaluation: EV } }).response).to.deep.include({ ticket: "apr-0002", policy_version: V2, policy_sha256: EMP(V2) });
    // Message charger complet (12.2) : le service recopie l'empreinte déclarée, il ne la calcule pas ; sans empreinte hexadécimale de 32 octets, requete_invalide.
    const s2 = new A.ServiceApprobation({ org_id: ORG_ID, journal_id: JOURNAL_ID, policy_version: V1, parametres, schemas: SCHEMAS });
    const approval = { rules: POLITIQUE_ASSUREUR, mode: "erreur", hold_timeout_ms: 50000, expire_after_ms: E, timeout_ms: 2000 };
    const declaree = "0x" + "ab".repeat(32);
    const rc = s2.traiter({ kind: "charger", at: T("08:00:00.000"), data: { org_id: ORG_ID, journal_id: JOURNAL_ID, environment: "developpement", policy_version: "v-ok", policy_sha256: declaree, approval, tools: [], requesters: [] } });
    expect(rc.accepted).to.equal(true);
    expect(rc.response).to.deep.equal({ policy_version: "v-ok", policy_sha256: declaree, approval_sha256: A.condenseApproval(approval), approval_candidates: [] });
    const r4 = s2.traiter({ kind: "evaluer", at: T("08:00:01.000"), data: { request: demande("sap.payments.create", { claim_id: "2026-1", amount: "7400.00", currency: "CHF", beneficiary_iban: "CH9300762011623852957" }, { version: "v-ok" }) } });
    expect([r4.response.decision, r4.response.policy_version, r4.response.policy_sha256, r4.response.approval_sha256]).to.deep.equal(["a_approuver", "v-ok", declaree, A.condenseApproval(approval)]);
    expect(s2.traiter({ kind: "charger", at: T("08:00:02.000"), data: { org_id: ORG_ID, journal_id: JOURNAL_ID, environment: "developpement", policy_version: "v-ko", policy_sha256: "ab", approval, tools: [], requesters: [] } }).reason).to.equal("requete_invalide");
  });

  it("vecteurs tickets/ : chaque réponse evaluer porte la version de la requête (évaluation, nouveau) ou celle du ticket rapproché, et l'empreinte synthétique de cette version ; politique-changee garde V1 pour le ticket de V1 après le charger de V2", function () {
    let rapproches = 0;
    for (const [f, t] of Object.entries(traces)) {
      const versionDesTickets = {};
      // Condensé de l'approval de trace de cette trace (A.6) : le noyau des traces l'envoie au charger de chaque version.
      const condense = A.condenseApproval(A.approvalTrace({ expire_after_ms: t.expire_after_ms, approver_set: t.approver_set, separation: t.separation }));
      const versions = { [V1]: { policy_sha256: EMP(V1), approval_sha256: condense }, [V2]: { policy_sha256: EMP(V2), approval_sha256: condense } };
      t.steps.forEach((s, i) => {
        const r = s.expected.response;
        if (s.input.kind !== "evaluer" || r === null) return;
        const versionRequete = s.input.data.request.code.policy_version;
        const rapproche = r.ticket !== null && r.ticket_state !== "nouveau";
        if (r.ticket !== null && r.ticket_state === "nouveau" && !Object.hasOwn(versionDesTickets, r.ticket)) versionDesTickets[r.ticket] = versionRequete;
        const attendue = rapproche ? versionDesTickets[r.ticket] : versionRequete;
        expect([r.policy_version, r.policy_sha256, r.approval_sha256], `${f} pas ${i + 1}`).to.deep.equal([attendue, EMP(attendue), condense]);
        expect(A.politiqueEpinglee(r, { versions, versionRequete, versionRetenue: rapproche ? versionDesTickets[r.ticket] : null }), `${f} pas ${i + 1}`).to.equal(true);
        if (rapproche) rapproches++;
      });
    }
    // Douze ré-émissions reconnues dans les traces (en_attente, approuve, refuse, expire).
    expect(rapproches).to.be.at.least(12);
    const t = traces["politique-changee.json"];
    const k = t.steps.findIndex((s) => s.input.kind === "charger");
    expect(t.steps[k].input.data.policy_version).to.equal(V2);
    const apres = t.steps.slice(k + 1).filter((s) => s.input.kind === "evaluer");
    expect(apres.map((s) => [s.expected.response.ticket, s.expected.response.policy_version])).to.deep.equal([["apr-0002", V2]]);
    expect(t.steps.slice(0, k).filter((s) => s.input.kind === "evaluer").every((s) => s.expected.response.policy_version === V1)).to.equal(true);
  });

  it("reponses-evaluer/cas.json : chaque cas rejoué par la référence du noyau ; les cinq cas négatifs de la révision ont la raison politique_non_epinglee ; les cas valides couvrent les sept combinaisons", function () {
    const f = lire("reponses-evaluer", "cas.json");
    expect(f.version).to.equal(0);
    const vues = new Set();
    for (const c of f.cases) {
      const politique = { versions: c.context.versions, versionRequete: c.context.request_policy_version, versionRetenue: c.context.retained_policy_version };
      const raison = A.raisonReponseInvalide(c.response, { decisionScellee: c.context.sealed_decision, politique });
      const a = A.actionMandataire(c.response, { decisionScellee: c.context.sealed_decision, politique });
      expect([raison === null, raison, a.action], c.id).to.deep.equal([c.expected.valid, c.expected.reason, c.expected.action]);
      if (c.expected.valid) {
        vues.add(`${c.response.decision}/${c.response.ticket_state}`);
        expect(A.erreursSchema(c.response, SCHEMAS, "reponse_evaluer"), c.id).to.deep.equal([]);
      } else expect(a).to.deep.include({ error: DEGRADE, consigner: "approval_response_invalid" });
      for (const v of Object.values(c.context.versions)) expect([v.policy_sha256, v.approval_sha256]).to.deep.equal([v.policy_sha256, v.approval_sha256].map((x) => (/^0x[0-9a-f]{64}$/.test(x) ? x : "hex 32 octets attendu")));
    }
    expect([...vues].sort()).to.deep.equal(["a_approuver/en_attente", "a_approuver/nouveau", "autorise/approuve", "autorise/null", "refuse/expire", "refuse/null", "refuse/refuse"]);
    const parId = Object.fromEntries(f.cases.map((c) => [c.id, c]));
    for (const id of ["huit-membres", "empreinte-autre", "version-inconnue", "version-de-la-requete-pour-un-ticket-rapproche", "approval-sha256-autres-regles"]) expect(parId[id]?.expected, id).to.deep.equal({ valid: false, reason: "politique_non_epinglee", action: "erreur" });
    expect(Object.keys(parId["huit-membres"].response)).to.have.length(8);
    expect(parId["approval-sha256-autres-regles"].response.approval_sha256).to.not.equal(parId["autorise-sans-ticket"].response.approval_sha256);
    expect(parId["version-de-la-requete-pour-un-ticket-rapproche"].response.policy_version).to.equal(parId["version-de-la-requete-pour-un-ticket-rapproche"].context.request_policy_version);
    expect(parId["version-du-ticket-rapproche"].expected.valid).to.equal(true);
    expect(parId["version-du-ticket-rapproche"].response.policy_version).to.not.equal(parId["version-du-ticket-rapproche"].context.request_policy_version);
  });
});

// ---------------------------------------------------------------------------
// Matrice de couverture : chaque règle EX- de CT-3 et le test qui l'exerce,
// ou la raison pour laquelle cette implémentation ne peut pas la tester (elle
// vise la console, le noyau de CT-2, l'organisation ou un document).
// ---------------------------------------------------------------------------

const HORS = (raison) => `hors de cette implémentation : ${raison}`;
const COUVERTURE = {
  "EX-3.1": "EX-12.6, EX-3.1 (traces) ; ticket-v0 : autorise lié à un ticket après scellement approuve",
  "EX-3.2": "traces expire-* : échéance donne expire, jamais approuve ; EX-7.10",
  "EX-3.3": HORS("propriété de déploiement du service (aucune clé) ; la bibliothèque ne signe rien hors des tests"),
  "EX-3.4": HORS("garde des clés d'approbateur, console (CT-7)"),
  "EX-3.5": "EX-4.9, EX-6.6, AP-17 : membres hors évaluation sans effet",
  "EX-4.1": "4.3 : exemple complet ; EX-4.2 : charger",
  "EX-4.2": "politiques-invalides ; bornes d'EX-4.2 ; charger rend politique_invalide",
  "EX-4.3": "EX-4.3 : sélecteurs ; evaluation/selection.json",
  "EX-4.4": "EX-4.4 : pointeurs ; evaluation/pointeurs.json",
  "EX-4.5": "EX-4.5, EX-4.6 ; evaluation/nombres.json",
  "EX-4.6": "EX-4.5, EX-4.6 ; evaluation/nombres.json",
  "EX-4.7": "evaluation/chaines.json",
  "EX-4.8": "EX-4.8 : tables de Kleene ; evaluation/logique.json",
  "EX-4.9": "evaluation/ordre.json et ordre-inverse.json (règle retenue, contest_ms, fenêtre) ; EX-4.9, AP-12 ; EX-4.9, EX-6.6",
  "EX-4.10": "evaluation/niveaux.json (règle par défaut seulement si aucune règle ne s'applique)",
  "EX-4.11": "candidats/ ; sur-ensemble sûr",
  "EX-4.12": "traces fenetre-politique-changee et politique-changee ; evaluation/niveaux.json (fenetre-autre-version)",
  "EX-4.13": "EX-4.13, EX-6.7 ; politiques-invalides/schema-expression-reguliere.json",
  "EX-4.14": "EX-4.14 : avertissements (sélecteur, pointeur rédigé, fenêtre large, liste d'exclusion, demandeur sans identité) ; liste blanche (none sur dans) non signalée ; requesters de charger au journal du service (CT-2 EX-7.15)",
  "EX-5.1": "evaluation/assureur.json (automatique autorise et refuse) ; EX-5.8",
  "EX-5.2": "evaluation/niveaux.json (portée, outil, autre demandeur, autre bénéficiaire, portée indéterminée, fenetre-autre-outil)",
  "EX-5.3": "evaluation/niveaux.json (ouvrant ou non) ; trace fenetre-ouvrante",
  "EX-5.4": "EX-5.4, EX-5.6 ; traces fenetre-ouvrante et fenetre-politique-changee",
  "EX-5.5": "evaluation/niveaux.json (couverture, consommation) ; service avec la politique de 4.3",
  "EX-5.6": "evaluation/niveaux.json (fin, épuisée, autre version) ; traces fenetre-ouvrante (retrait à l'épuisement et à la fin), fenetre-politique-changee",
  "EX-5.7": "traces approuve-sans-contestation, jeu-reassigne (le seuil ne vient que du jeu)",
  "EX-5.8": "EX-5.8 ; EX-12.6",
  "EX-5.9": "traces contestation-*, jeu-change-pendant-contestation",
  "EX-5.10": "politiques-invalides/contest-ms-* ; bornes d'EX-4.2",
  "EX-6.1": "evaluation/ ; service avec la politique de 4.3 ; trace non-pret",
  "EX-6.2": "evaluation/ (table 6.3) ; EX-5.8",
  "EX-6.3": "evaluation/ (INDETERMINE) ; EX-5.8",
  "EX-6.4": "EX-6.4",
  "EX-6.5": "EX-6.5 ; evaluation/niveaux.json (fenetre-non-consommee)",
  "EX-6.6": "EX-4.9, EX-6.6, AP-17 ; evaluation/assureur-permute.json",
  "EX-6.7": "EX-4.13, EX-6.7 ; bornes d'EX-4.2",
  "EX-6.8": "test/observation.test.js : regleObservation (marque [observation <x>], nom fixe evaluation impossible, marque toujours dernière, bornes de CT-1), actionObservation",
  "EX-7.1": "TK-1, EX-7.1, EX-7.2 (époque) ; trace deja-decide-autre-demande",
  "EX-7.2": "TK-1, EX-7.1, EX-7.2",
  "EX-7.3": "trace reemission-en-attente (clé) ; trace politique-changee",
  "EX-7.4": "trace reemission-en-attente (run_id et intent hors de la clé)",
  "EX-7.5": "traces approuve-sans-contestation, refuse-seuil (actif pendant la reconnaissance), reservation-abandonnee",
  "EX-7.6": "traces reemission-en-attente, approuve-sans-contestation",
  "EX-7.7": "traces expire-sans-vote, contestation-apres-echeance, fenetre-ouvrante (minuteurs avant l'entrée, ordre, fin de fenêtre)",
  "EX-7.8": "traces (entrées refusées sans changement, requete_invalide dans acquittements-noyau) ; TK-12 (transitions)",
  "EX-7.9": "chaque trace rejouée",
  "EX-7.10": "EX-7.10, EX-7.11 ; trace acquittement-temporaire ; decisions/invalides/sg4-*",
  "EX-7.11": "EX-7.10, EX-7.11 : les huit raisons dans les traces",
  "EX-7.12": HORS("contenu des notifications, console (13.2)"),
  "EX-7.13": "EX-7.13",
  "EX-7.14": HORS("annulation par l'hôte, mandataire de CT-2 ; le service n'en est pas informé en v0, le ticket reste ouvert (traces reemission-en-attente)"),
  "EX-7.15": "traces retrait, retrait-administrateur",
  "EX-7.16": "EX-12.6 ; traces reemission-en-attente, approuve-sans-contestation, refuse-seuil, retrait, plafond (refus sans ticket)",
  "EX-7.17": "traces approuve-sans-contestation (une seule réponse approuve, puis en_attente, puis consomme), retenir-double-reemission (held)",
  "EX-7.18": "traces refuse-seuil, retrait (répétition à l'identique) ; reemission-en-attente (un argument différent fait une autre demande)",
  "EX-7.19": "trace reemission-en-attente (reserve : nouveau ; ouvrir d'un autre hachage refusé)",
  "EX-7.20": "trace reemission-en-attente (evaluer et ouvrir répétés) ; traces deja-decide, acquittements-noyau, expiration-noyau (acquitter et expiration répétés)",
  "EX-7.21": "traces politique-changee, fenetre-politique-changee",
  "EX-7.22": "TK-12 (documents ticket-v0 seuls) ; service avec la politique de 4.3",
  "EX-7.23": "TK-12",
  "EX-7.24": "EX-7.24 (arguments, événement, pièce, valeurs de portée)",
  "EX-7.25": "trace reservation-abandonnee (ouvrir tardif) ; HORS : redémarrage du noyau (CT-2)",
  "EX-7.26": "trace vote-remplace",
  "EX-7.27": "traces vote-remplace, contestation-*, recusation-refus-maintenu, jeu-seuil-abaisse",
  "EX-7.28": "remises des traces (exactement le seuil effectif de signatures) ; traces vote-remplace (ordre d'acceptation, motif), jeu-seuil-abaisse",
  "EX-7.29": "trace seuil-inatteignable",
  "EX-7.30": HORS("service d'approbation, étape 6 : chiffrement AES-256-GCM de chaque enregistrement de l'état (données associées de nature et de numéro, disposition sous state_dir/etat, refus de démarrer sur un enregistrement indéchiffrable) ; la bibliothèque ne persiste rien"),
  "EX-8.1": "EX-8.1 (réseau Hardhat, jeu_non_attendu) ; trace jeu-reassigne",
  "EX-8.2": "politiques-invalides/statique-* (AP-4) ; trace jeu-statique",
  "EX-8.3": "EX-8.3 ; trace non-pret ; trace jeu-illisible (jeu de repli)",
  "EX-8.4": "trace jeu-illisible ; EX-9.10 (jeu_non_fige dans la trace jeu-illisible)",
  "EX-8.5": "EX-8.5, EX-8.6 (réseau Hardhat)",
  "EX-8.6": "EX-8.5, EX-8.6 ; traces jeu-change-membre-retire, jeu-reassigne, jeu-seuil-abaisse, jeu-change-pendant-contestation",
  "EX-8.7": "traces (T8 seulement sur une lecture égale postérieure) ; trace jeu-statique",
  "EX-8.8": "A.2 et 8.4 ; remises des traces",
  "EX-8.9": "remises des traces (members triés, threshold de la lecture)",
  "EX-8.10": HORS("CT-6 inchangé"),
  "EX-8.11": HORS("obligation de l'organisation, non vérifiable en v0"),
  "EX-9.1": "EX-9.1, EX-9.2",
  "EX-9.2": "EX-9.1, EX-9.2",
  "EX-9.3": "A.8 (r et s hors de [1, n − 1] compris) ; trace signature-hors-jeu",
  "EX-9.4": "test/console.test.js : marques de l'intention (intent_status) et effets « connu après exécution » (modeles/, Chromium) ; HORS : affichage de la console d'exploitation (13.2)",
  "EX-9.5": HORS("console"),
  "EX-9.6": HORS("console ; condensesVote fournit A, D_A et M (EX-9.1)"),
  "EX-9.7": "EX-9.7 ; decisions/invalides/sg5-signature-sur-la-chaine.json ; trace signature-hors-jeu",
  "EX-9.8": HORS("console"),
  "EX-9.9": HORS("conduite de l'approbateur"),
  "EX-9.10": "EX-9.10 ; traces ordre-des-raisons-de-vote, signature-hors-jeu, recusation, separation-auto-approbation, vote-remplace",
  "EX-9.11": "decisions/ (cas ordre-*, ordre-sg6-sg7 compris)",
  "EX-9.12": "decisions/invalides/sg7-auto-approbation.json, sg7-refus-par-le-demandeur.json, ordre-sg6-sg7.json ; decisions/valides/separation-permise.json ; SG-7 (CT-2 EX-7.5)",
  "EX-9.13": "decisions/invalides/sg6-refus-seuil-non-atteint.json ; trace refuse-seuil",
  "EX-9.14": "traces (reason du t-ième vote) ; détecteurs de rédaction du noyau : CT-2 EX-10.24 (redigerMotifDecision) ; avertissement de la page de référence (test/console.test.js)",
  "EX-9.15": "test/console.test.js : CS-1 à CS-4 (modeles/, ordre et complétude de blocking, plusieurs-defauts)",
  "EX-9.16": "test/console.test.js : CS-2 (feuilles, verifie, non_verifiable, different ; exemple d'EX-9.16)",
  "EX-9.17": "test/console.test.js : CS-3 (A, JCS(A), D_A, H d'apr-2201 ; empreinte_divergente pour l'une ou l'autre décision) ; les deux empreintes de chaque décision affichées (Chromium)",
  "EX-9.18": "test/console.test.js : empreinte et groupes (exemple d'EX-9.18), affichés dans Chromium",
  "EX-9.19": "test/console.test.js : utf8 de chaque condensé égal à estUtf8 (aucun D_A des vecteurs n'est de l'UTF-8, aucun modèle n'a condense_utf8) ; HORS : l'avertissement affiché, faute d'un D_A qui soit de l'UTF-8 (probabilité 1,0 × 10⁻⁸)",
  "EX-9.20": "test/console.test.js : consignes d'EX-9.20 affichées sur l'écran de signature, dont la console saine ouverte à son origine (Chromium) ; HORS : ce que fait l'approbateur",
  "EX-9.21": "test/console.test.js : CS-6, CS-7 (reponses/, exemple d'EX-9.21) ; formes de signature dans Chromium",
  "EX-9.22": "test/console.test.js : la forme est contrôlée avant tout recouvrement (v 37 et 38, 64 octets refusés), D_A à octet nul (apr-c0-542) ; HORS : scripts de confrontation",
  "EX-10.1": "traces separation-* ; EX-9.10",
  "EX-10.2": "traces separation-*, recusation",
  "EX-10.3": "trace jeu-change-membre-retire (vote écarté au nouveau gel) ; trace seuil-inatteignable ; trace recusation-refus-maintenu (refus d'un récusé gardé)",
  "EX-10.4": "traces recusation, recusation-refus-maintenu, contestation-objection-maintenue",
  "EX-10.5": "trace separation-auto-permise ; HORS : refus de la console",
  "EX-10.6": "trace refuse-seuil (C = 0 : refus compté)",
  "EX-10.7": "traces contestation-objection-levee, contestation-objection-maintenue, contestation-refus-anterieur (refus avant le seuil)",
  "EX-10.8": "traces contestation-objection-levee, contestation-objection-maintenue",
  "EX-10.9": "trace contestation-apres-echeance",
  "EX-10.10": "traces (service : max_open_tickets, escalation) ; HORS : configuration de la console",
  "EX-10.11": "EX-7.13 (escalade sans effet sur l'état et l'échéance)",
  "EX-10.12": HORS("service d'approbation, étape 6 : document configuration-approbation-v0 lu par --config, règles hors schéma de la table d'EX-10.12 (dont jeton_exige_production) et résolution des secrets ; la bibliothèque ne lit aucune configuration"),
  "EX-10.13": HORS("serveur de console, étape 6 : document configuration-console-v0 lu par --config et règles hors schéma de la table d'EX-10.13"),
  "EX-10.14": HORS("service d'approbation et serveur de console, étape 6 (révision 0.6) : refus au démarrage en une ligne rapport_validation (test/approbation-service-configuration.test.js) ; la bibliothèque ne démarre aucun service"),
  "EX-11.1": "EX-11.1",
  "EX-11.2": "EX-11.1",
  "EX-11.3": "EX-11.3, EX-11.7",
  "EX-11.4": "EX-11.4 (CT-2 EX-4.50 : signal en_attente pour toute autre requête, finRetention) ; trace retenir-double-reemission",
  "EX-11.5": "trace retenir-double-reemission (held) ; HORS : relais de la requête retenue par le noyau de CT-2",
  "EX-11.6": HORS("notifications/progress du mandataire de CT-2"),
  "EX-11.7": "EX-11.3, EX-11.7 (a_approuver et refuse portent le signal d'approbation, CT-2 EX-4.49 ; autorise d'un ticket approuvé est relayé)",
  "EX-11.8": "EX-11.8 (_meta serverInfo, deux ères, premier objet d'EX-4.49 de CT-2)",
  "EX-11.9": HORS("fichiers d'intégration des hôtes (CT-2 §19.5)"),
  "EX-11.10": HORS("l'enregistreur de CT-2 ; actionMandataire ne produit ni tâche ni InputRequiredResult"),
  "EX-11.11": "test/observation.test.js : MODES_ATTENTE (troisième valeur observation), schéma de configuration étendu, actionMandataire en mode observation",
  "EX-11.12": "test/observation.test.js : evaluerObservation sur chaque cas de evaluation/assureur.json (règle et décision d'evaluer, sans ticket, fenêtres non consommées)",
  "EX-11.13": "test/observation.test.js : fenêtre ouverte, rang 2 et marque [fenetre …] sans unité consommée (paiement-2500-fenetre-ouverte)",
  "EX-11.14": HORS("journal du service d'approbation (comptes par règle et par décision), service à construire"),
  "EX-11.15": "test/observation.test.js : refusEntreeObservation et controlesConfiguration (retenuesSansDecision : tickets_ouverts) ; sortie du mode sans condition",
  "EX-12.1": HORS("transport HTTP du service (phase 2)"),
  "EX-12.2": HORS("authentification du canal (phase 2, CT-7)"),
  "EX-12.3": HORS("propriété de déploiement du service"),
  "EX-12.5": "EX-4.2 : charger ; CT-2 EX-7.15 (messageCharger, requesters)",
  "EX-12.6": "EX-12.6 (combinaisonAdmise, approver_set de nouveau, huit membres) ; EX-12.6 : réponse hors des sept combinaisons, -31010 ; CT-2 EX-7.16 (reponseEvaluerApplicable) ; révision 0.5 : policy_version et policy_sha256 (politiqueEpinglee, politique_non_epinglee, reponses-evaluer/)",
  "EX-12.7": HORS("délai de réponse du service déployé ; evaluer ne lit pas le registre (EX-8.3)"),
  "EX-12.8": HORS("attente longue decisions (phase 2)"),
  "EX-12.9": "traces (acquitter : T11 à T16, T20 ; held, approval) ; decisions/ ; CT-2 EX-7.19 (messageAcquitter)",
  "EX-12.10": "trace approuve-sans-contestation (consommer) ; CT-2 EX-7.20 (messageConsommer, aReconsommer)",
  "EX-12.11": "traces deja-decide, expiration-noyau (expiration avec approval) ; approver_set de la réponse nouveau (EX-12.6) ; CT-2 EX-9.4 (expirationParLeNoyau, messageExpiration)",
  "EX-12.12": HORS("point GET /v0/etat (phase 2)"),
  "EX-12.13": "test/console.test.js : AN-10 (controles-canal.json, identite_invalide avant tout autre contrôle) ; HORS : refus des méthodes du noyau sur le canal de la console (phase 2)",
  "EX-12.14": "test/console.test.js : vue du ticket d'exemple (12.9) égale à console/modeles/apr-2201-approuve.json ; AN-10 (controles-canal.json : consulter par une session éligible, un administrateur, le demandeur, une entrée désactivée ; ordre session hors de l'organisation, ticket_inconnu, session non éligible ; tickets) ; effets non résolus (effet-connu-apres-execution, Chromium)",
  "EX-12.15": "test/console.test.js : separation.requester_directory_addresses et avertissement separation_incomplete (modeles/, Chromium)",
  "EX-12.16": "test/console.test.js : corps de voter exact (reponses/, Chromium) ; AN-10 (controles-canal.json : voter et recuser d'une autre adresse que l'adresse active, session_non_autorisee)",
  "EX-12.17": "test/console.test.js : annuaireDeSession (annuaire réduit), revision et operations des traces ; HORS : persistance fsync du service (phase 2)",
  "EX-12.18": "test/console.test.js : les méthodes de l'annuaire ne touchent qu'à l'annuaire (appliquerOperation) ; approbation.mjs n'en dépend pas",
  "EX-12.19": "test/console.test.js : AN-10 (controles-canal.json : retrait par le demandeur, par un administrateur, refus d'un approbateur qui présente by = launched_by) ; traces retrait (T10, retrait_non_autorise)",
  "EX-12.20": "test/observation.test.js : bloc annoté d'EX-12.20 conforme à ticket/reponse_evaluer et égal à evaluerObservation sur paiement-7400 ; reponseObservationAdmise refuse ticket, ticket_state, approval ou approver_set non nuls",
  "EX-12.21": HORS("service d'approbation, étape 6 : méthode tickets du canal de la console (contest_ms, contest, related et ordre des refus de consulter) ; la bibliothèque ne tient aucune liste de tickets"),
  "EX-12.22": HORS("service d'approbation, étape 6 (révision 0.6) : commande sonde --url (test/approbation-service-configuration.test.js) ; la bibliothèque n'a pas de sonde"),
  "EX-12.4": HORS("canal console → service authentifié (phase 2) ; session_identity inscrite dans les transitions"),
  "EX-13.1": "test/console.test.js : la page ne lit, ne reçoit ni ne dérive aucune clé (propriétés statiques) ; la signature est faite par le fournisseur simulé (Chromium) ; HORS : console d'exploitation (phase 2)",
  "EX-13.2": "test/console.test.js : contrôles 9 et 12 d'EX-9.15 (modeles/), controleVote (AN-8), scénario annuaire dans Chromium ; HORS : authentification de la console d'exploitation (phase 2)",
  "EX-13.3": HORS("console (phase 2) ; notification indépendante de chaque vote inscrit"),
  "EX-13.4": "test/console.test.js : EX-13.35 (en-têtes, intégrité, Trusted Types, encadrement) ; HORS : construction reproductible et publication (CT-7, CT-8)",
  "EX-13.5": HORS("console (phase 2) ; les actions sont les entrées voter, recuser, retirer des traces"),
  "EX-13.6": "test/console.test.js : la page de référence avertit que le motif est écrit sans pouvoir être effacé ; HORS : console d'exploitation (phase 2)",
  "EX-13.7": "test/console.test.js : AN-1 (identité canonique), messages.json, traces (identite_invalide)",
  "EX-13.8": HORS("serveur de console d'exploitation et système d'identité du client (phase 2) : réauthentification avant chaque action"),
  "EX-13.9": "test/console.test.js : annuaires/reference.json égal à l'exemple de 13.4, conforme à annuaire-approbateurs-v0",
  "EX-13.10": "test/console.test.js : AN-6, AN-7 (invariants après chaque pas des traces, adresse jamais réattribuée)",
  "EX-13.11": HORS("service et dossiers : aucune identité dans un événement, un dossier ou un rapport (le format v0 n'en porte pas)"),
  "EX-13.12": "test/console.test.js : AN-2 (messages.json, exemple d'EX-13.12)",
  "EX-13.13": "test/console.test.js : traces (préparation, défi remplacé, défi effacé) ; inscription dans Chromium (texte reconstruit, altéré : aucun appel au portefeuille)",
  "EX-13.14": "test/console.test.js : inscriptions.json (origine_differente) ; la page compare l'origine du texte à location.origin",
  "EX-13.15": "test/console.test.js : AN-3, AN-4 (inscriptions.json, ordre des raisons, défi présenté)",
  "EX-13.16": "test/console.test.js : AN-5 (domaines.json, préimages de 60 et d'au moins 468 octets)",
  "EX-13.17": "test/console.test.js : AN-6 (traces auto-validation, rotation, revocation, desactivation, alias-demandeur, confiscation) ; HORS : la vérification par l'administrateur avant de valider (procédure de l'organisation)",
  "EX-13.18": "test/console.test.js : AN-8 (controles-vote.json, actionRetrait), scénario annuaire dans Chromium",
  "EX-13.19": "test/console.test.js : AN-9 (exports/, dont le rejeu de changer_administrateurs et le pointeur /administrators)",
  "EX-13.20": "test/console.test.js : la page n'appelle qu'eth_requestAccounts et personal_sign (propriétés statiques, Chromium)",
  "EX-13.21": "test/console.test.js : un seul personal_sign après l'action explicite, aucun avant l'écran de l'empreinte (Chromium) ; réponse tardive ignorée (délai) ; changement de ticket pendant l'écran ou les attentes (Chromium)",
  "EX-13.22": "test/console.test.js : CS-8 (decouverte/), aucun portefeuille 1 000 ms après la découverte et pas avant, annonce en double, aucune présélection (Chromium)",
  "EX-13.23": "test/console.test.js : eth_requestAccounts après le choix, adresse active seule retenue, affichée quand elle n'est pas exposée, retenue après accountsChanged (Chromium)",
  "EX-13.24": "test/console.test.js : CS-5 (requetes/), params exacts [D_A, adresse] et [texte en hexadécimal, adresse] (Chromium)",
  "EX-13.25": "test/console.test.js : CS-6 (4900, 4901 sans demande de réseau) ; la page n'appelle ni eth_chainId ni de changement de chaîne",
  "EX-13.26": HORS("portefeuille matériel réel : le parcours b passe par le même fournisseur EIP-1193 que le parcours a"),
  "EX-13.27": HORS("parcours c (WalletConnect v2), désactivé par défaut, non offert par la console de référence"),
  "EX-13.28": "test/console.test.js : CS-9 (fichiers-cle/, lireFichierCle, signerCondense et effacement)",
  "EX-13.29": "test/console.test.js : CS-6 (reponses/, codes EIP-1193), refus 4001, mauvaise adresse, formes, pannes de l'inscription (texte refusé, inscription_expiree) (Chromium)",
  "EX-13.30": "test/console.test.js : délai dans Chromium (delai_depasse, signature tardive non envoyée)",
  "EX-13.31": "test/console.test.js : bibliothèque, page et test de bout en bout présents",
  "EX-13.32": "test/console.test.js : primitives contre node:crypto, ethers et journal.mjs ; aucune importation ; rejeu de toutes les familles ; test/console-primitives.test.js : test différentiel déterministe (SHA-256 d'un compteur) de sha256, hmacSha256, pbkdf2Sha256, scrypt, aes128Ctr (débordement de 2^128), keccak256, adresseDeCle, signerHachage, recouvrerAdresse (s haut, recid inversé) et condenseEIP191 contre node:crypto, @noble/hashes, @noble/curves et ethers",
  "EX-13.33": "test/console.test.js : index.html à jour, intégrités, DOM par createElement et textContent, parcours nominal et inscription (Chromium)",
  "EX-13.34": "test/console.test.js : propriétés statiques de la page ; window.ethereum jamais lu (Chromium)",
  "EX-13.35": "test/console.test.js : en-têtes exacts, script en ligne non exécuté, innerHTML refusé, bibliothèque ou script d'entrée altérés bloqués, module sans intégrité bloqué par Integrity-Policy, page encadrée non chargée (Chromium)",
  "EX-13.36": "test/console.test.js : console de référence dans Chromium (sautée avec la raison si Playwright ou Chromium manque, sauf sous NOORTRACE_EXIGER_CHROMIUM=1, où elle échoue ; travail console-chromium de l'intégration continue)",
  "EX-13.37": "test/console.test.js : recopierAdministrateurs (opération changer_administrateurs, liste inchangée sans opération, liste invalide refusée), droits d'administrateur à partir de l'opération ; AN-9 (exports administrateurs-*)",
  "EX-13.38": HORS("service d'approbation, étape 6 : annuaire et défis non expirés persistés chiffrés sous state_dir avant la réponse (EX-7.30), préséance à la reprise"),
  "EX-13.39": HORS("service d'approbation, étape 6 : livraison par le service seul au webhook de notifications, boîte d'envoi ; la console n'en livre aucune"),
  "EX-13.40": HORS("service d'approbation, étape 6 : document de notification ($defs/notification de configuration-approbation-v0) et destinataires"),
  "EX-13.41": HORS("service d'approbation, étape 6 : en-tête NOORTRACE-Signature (HMAC-SHA256 de clé notifications.key)"),
  "EX-13.42": HORS("service d'approbation, étape 6 : livraison au webhook (délai, reprises, abandon, file de 10 000, lignes du journal du service)"),
  "EX-13.43": HORS("serveur de console, étape 6 : chemins et méthodes servis sous console_origin"),
  "EX-13.44": HORS("serveur de console, étape 6 : GET /v0/sante ($defs/reponse_sante de console-service-v0) et commande noortrace-console sonde"),
  "EX-13.45": HORS("serveur de console, étape 6 : découverte OIDC, flux par code avec PKCE et authentification du client"),
  "EX-13.46": HORS("serveur de console, étape 6 : vérification du jeton d'identité par le serveur, jamais par la page"),
  "EX-13.47": HORS("serveur de console, étape 6 : système d'identité local, refusé en production"),
  "EX-13.48": HORS("serveur de console, étape 6 : sessions en mémoire, réauthentification"),
  "EX-13.49": HORS("serveur de console, étape 6 : garde d'hôte, contrôle d'Origin, corps JSON et relais vers le service"),
  "EX-14.1": "trace plafond (défaut 20, par launched_by) ; EX-8.3, EX-14.1",
  "EX-14.2": HORS("regroupement des notifications, console (tickets refusés récents du même demandeur et du même outil)"),
  "EX-A.1": "génération déterministe ; racine étrangère et --sortie sans répertoire refusées",
  "EX-A.2": "les attendus de chaque famille sont dans ses propres fichiers (acceptation-attendu.json à part)",
  "EX-A.3": "chaque famille validée par son $defs",
  "EX-A.4": "épreuve d'acceptation",
  "EX-A.5": "épreuve d'acceptation (consigne, répertoire sans attendu)",
  "EX-A.6": "chaque trace rejouée ; EX-A.6 (signatures)",
  "EX-A.7": "traces de l'annexe A.7 présentes",
  "EX-A.8": "decisions/ ; EX-A.8",
  "EX-A.9": "ce fichier",
  "EX-A.10": HORS("vérificateur Go indépendant (spec/vecteurs/ct-3/verificateur-independant), exécuté à part"),
  "EX-A.11": HORS("intégration continue (.github/workflows/ci.yml)"),
  "EX-A.12": "test/console.test.js : annuaire/ régénéré à l'identique, conforme, rejoué (AN-1 à AN-10)",
  "EX-A.13": "test/console.test.js : chaque raison d'EX-13.15, chaque code d'EX-13.19, chaque raison d'EX-13.18 ont un cas",
  "EX-A.14": "test/console.test.js : rejeu par console.mjs ; HORS : vérificateur Go et confrontation tierce, exécutés à part",
  "EX-A.15": "test/console.test.js : console/ (modèles, requêtes dont apr-c0-542, réponses, découverte, fichiers de clé)",
  "EX-A.16": "test/console.test.js : chaque cas conforme à son $defs, deux générations identiques, signatures RFC 6979 égales à celles d'ethers",
  "EX-A.17": "test/console.test.js : consigne et gabarit seuls dans acceptation-console/, grille conforme et fondée sur des règles de CT-3 ; HORS : l'épreuve elle-même (lecteurs humains)",
  "EX-A.18": HORS("confrontation tierce (spec/vecteurs/ct-3/confrontation/, eth-account et ethers), rejouée par test/confrontation.test.js quand l'outil est présent"),
  "EX-A.19": HORS("intégration continue (travail de confrontation de .github/workflows/ci.yml)"),
  "EX-A.20": "reponses-evaluer/cas.json : chaque cas rejoué par la référence du noyau (EX-12.6, CT-2 EX-7.16)",
  "EX-A.21": "test/approbation-notifications-vecteurs.test.js : notifications/notifications.json, documents, corps, tailles, SHA-256 et en-têtes NOORTRACE-Signature (13.19, EX-13.40, EX-13.41)",
};

describe("CT-3 : matrice de couverture des règles EX-", function () {
  it("chaque règle EX- de la spécification a une entrée, et aucune entrée n'est orpheline", function () {
    const regles = [...MD.matchAll(/\*\*(EX-[0-9A]+\.[0-9]+)\*\*/g)].map((m) => m[1]);
    expect(regles.length).to.be.at.least(193);
    expect(Object.keys(COUVERTURE).sort()).to.deep.equal([...new Set(regles)].sort());
    const testables = Object.values(COUVERTURE).filter((v) => !v.startsWith("hors de cette implémentation")).length;
    expect(testables).to.be.at.least(140);
  });
});

import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { PROJECT_ROOT } from "../scripts/lib/noortrace.mjs";
import * as J from "../scripts/lib/journal.mjs";
import * as V from "../scripts/lib/verificateur.mjs";
import { genererCt6, verifierRepertoire } from "../scripts/vecteurs/generer-ct6.mjs";
import { dossierAleatoire, ecrireDossier } from "./fixtures/verificateur/dossier-aleatoire.mjs";

// LE VÉRIFICATEUR DE RÉFÉRENCE DE CT-6 (spec/CT-6-verificateur.md) :
// scripts/verify/dossier.mjs et scripts/lib/verificateur.mjs, qui réunissent
// les huit contrôles. Les tests rejouent les dossiers de spec/vecteurs/ct-6
// par la ligne de commande (codes de retour, statuts, raisons, avertissements,
// énoncé et borne dans les deux langues), valident chaque rapport JSON contre
// rapport-verification-v0, reconstruisent l'énoncé du dossier complet
// fragment par fragment à partir des attendus des familles (eux-mêmes
// confrontés à openssl, python-opentimestamps et go-ethereum), vérifient la
// compatibilité avec les quarante dossiers de CT-1 (EX-6.14, V-7), les
// entrées inutilisables (code 2), les limites de taille, les options
// --pieces, --second-manifeste, --exiger et --langue, et la génération
// déterministe de spec/vecteurs/ct-6.

const SPEC = path.join(PROJECT_ROOT, "spec");
const CT6 = path.join(SPEC, "vecteurs", "ct-6");
const CT1 = path.join(SPEC, "vecteurs", "ct-1");
const DOSSIERS = path.join(CT6, "dossiers");
const ANCRES_TEST = path.join(CT6, "ancres", "ancres-test.json");
const CHAINE = path.join(CT6, "ots", "entetes", "chaine.json");
const COMPLET = path.join(DOSSIERS, "valide-seq-7-complet");
const SCHEMAS = J.registreSchemas(V.FICHIERS_SCHEMAS.map(({ fichier }) => JSON.parse(fs.readFileSync(path.join(SPEC, "schemas", fichier), "utf8"))));
const lireJSON = (...p) => J.analyserJSONStrict(fs.readFileSync(path.join(...p)));
const tmp = (prefixe) => fs.mkdtempSync(path.join(os.tmpdir(), prefixe));

function lancer(args) {
  const r = spawnSync(process.execPath, [path.join(PROJECT_ROOT, "scripts", "verify", "dossier.mjs"), ...args], { encoding: "utf8", cwd: PROJECT_ROOT, maxBuffer: 64 * 1024 * 1024 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}
/** Rapport JSON validé contre rapport-verification-v0, et concordance code / exit_code. */
function rapportJSON(args) {
  const r = lancer([...args, "--json"]);
  const doc = JSON.parse(r.stdout);
  const erreurs = J.validerSchema(doc, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS });
  expect(erreurs, `${args.join(" ")} : rapport non conforme`).to.deep.equal([]);
  expect(doc.exit_code, args.join(" ")).to.equal(r.code);
  return { ...r, doc };
}
/** Arguments du vérificateur pour un dossier de spec/vecteurs/ct-6/dossiers, d'après son attendu.json. */
function argumentsDossier(nom) {
  const a = lireJSON(DOSSIERS, nom, "attendu.json");
  const args = [path.join(DOSSIERS, nom)];
  if (a.anchors) args.push("--ancres", path.resolve(DOSSIERS, nom, a.anchors));
  if (a.bitcoin_headers) args.push("--entetes-bitcoin", path.resolve(DOSSIERS, nom, a.bitcoin_headers));
  return { a, args };
}

// ---------------------------------------------------------------------------
describe("CT-6 : dossiers complets de spec/vecteurs/ct-6 par la ligne de commande", function () {
  this.timeout(300_000);
  const noms = fs.readdirSync(DOSSIERS).sort();

  it("les dossiers de l'annexe A.7 sont tous présents, chacun avec son attendu.json", function () {
    const attendus = [
      "valide-seq-7-complet", "valide-seq-7-complet-sans-ancres", "valide-seq-7-complet-sans-entetes", "valide-t11-qualification-declaree",
      ...["t1-octet-en-trop", "t2-jeton-autre-manifeste", "t3-message-digest", "t4-ess-autre-certificat", "t5-sha1", "t6-signature", "t7-tsa-expiree", "t8-eku-non-critique", "t9-extension-critique", "t10-tsa-revoquee"].map((x) => `invalide-${x}`),
      ...["o1-octet-en-trop", "o2-preuve-autre-manifeste", "o3-resultat-trop-long", "o4-mauvaise-hauteur", "o5-chaine-sans-travail"].map((x) => `invalide-${x}`),
      "non-execute-o6-profondeur", "non-execute-o7-en-attente", "valide-deux-attestations",
      ...["r1-sans-ancre", "r2-jeu-substitue", "r3-validateurs-declares", "r4-autre-chaine", "r5-quorum", "r6-entete-modifie", "r7-recu-falsifie", "r8-autre-contrat", "r9-cloture-autre-periode", "r10-inscription-cle-inconnue", "n3-cle-enregistreur", "n4-cle-chaine"].map((x) => `invalide-${x}`),
      // Ajoutés par la révision des constats : F3 selon la décision, provenance par clé, jeux multiples,
      // choix de l'autorité, CN illisible, révocation de l'ancre, valeur DEFAULT, URI vide, branche hors
      // profil, point de contrôle hors des en-têtes, P-1 en échec avec les cinq parties.
      "valide-decision-refusee", "valide-decision-expiree", "valide-provenance-mixte", "valide-deux-jeux-validateurs", "valide-t7-deux-autorites", "valide-unite-sans-cn",
      "invalide-t10-unite-epinglee-revoquee", "invalide-t1-default-explicite", "invalide-t1-cn-utf8-invalide", "valide-attente-uri-vide", "valide-o3-branche-hors-profil", "non-execute-o5-point-de-controle-hors-entetes", "invalide-p1-manifeste-membre-en-trop",
    ];
    expect(noms).to.include.members(attendus);
    for (const n of noms) expect(fs.existsSync(path.join(DOSSIERS, n, "attendu.json")), n).to.equal(true);
    // Chaque vérification T-, O-, R-, N-3, N-4 est visée par au moins un dossier invalide.
    const cibles = noms.map((n) => lireJSON(DOSSIERS, n, "attendu.json").target).filter(Boolean);
    for (const id of ["T-1", "T-2", "T-3", "T-4", "T-5", "T-6", "T-7", "T-8", "T-9", "T-10", "O-1", "O-2", "O-3", "O-4", "O-5", "R-1", "R-2", "R-3", "R-4", "R-5", "R-6", "R-7", "R-8", "R-9", "R-10", "N-3", "N-4"]) expect(cibles, id).to.include(id);
  });

  it("chaque dossier rend le code, les vérifications en échec, les statuts, les non-exécutions, les avertissements, l'énoncé et la borne de son attendu.json (V-1 à V-5)", function () {
    for (const nom of noms) {
      const { a, args } = argumentsDossier(nom);
      const { code, doc } = rapportJSON(args);
      expect(code, nom).to.equal(a.exit_code);
      // Complément du 2026-11-23 (EX-6.26) : `valid` dit qu'aucune vérification n'échoue ; le verdict d'un tel dossier
      // des vecteurs est `incomplet` (pièces d'essai), et le rapport dit pourquoi (EX-8.12).
      expect(doc.verdict, nom).to.equal(a.valid ? "incomplet" : "invalide");
      // Complément du 2026-12-27 (EX-6.26) : s'y ajoute la confiance non ancrée quand le dossier est vérifié sans fichier
      // d'ancres (clés d'enregistreur du dossier seul) ou qu'un contrôle n'est pas exécuté faute d'ancre.
      const nonAncree = a.anchors === null || doc.controls.some((c) => c.status === "non_execute" && c.reason === "ancre_absente");
      expect(doc.incomplete_reasons, nom).to.deep.equal(!a.valid ? [] : nonAncree ? ["piece_essai", "confiance_non_ancree"] : ["piece_essai"]);
      // La borne posée par la conception (EX-6.12) suit les contrôles non exécutés et leur raison.
      const non = doc.controls.filter((c) => c.status === "non_execute");
      expect(a.bound, nom).to.deep.equal(non.length ? { fr: `verdict borné : ${non.map((c) => `contrôle ${c.number} non exécuté (${c.reason})`).join(", ")}`, en: `bounded verdict: ${non.map((c) => `control ${c.number} not run (${c.reason})`).join(", ")}` } : null);
      expect(doc.failed_checks, nom).to.deep.equal(a.failed_checks);
      expect(Object.fromEntries(doc.controls.map((c) => [String(c.number), c.status])), nom).to.deep.equal(a.control_statuses);
      expect(doc.checks.filter((c) => c.status === "non_execute").map((c) => ({ id: c.id, reason: c.reason })), nom).to.deep.equal(a.not_executed);
      expect(doc.warnings.map((w) => w.id), nom).to.deep.equal(a.warnings);
      expect(doc.statement, nom).to.deep.equal(a.statement);
      expect(doc.bound, nom).to.equal(a.bound === null ? null : a.bound.fr);
      // V-1 : admitted conforme à la table 6.2 ; blocking_unexecuted = non exécutées sans raison admise.
      for (const c of doc.checks) expect(c.admitted, `${nom} ${c.id}`).to.equal(c.status === "non_execute" ? c.reason !== "prerequis_en_echec" : null);
      // Révision 0.3 : les AT- n'entrent ni dans failed_checks ni dans blocking_unexecuted (EX-5.11).
      expect(doc.blocking_unexecuted, nom).to.deep.equal(doc.checks.filter((c) => c.admitted === false && !c.id.startsWith("AT-")).map((c) => c.id));
      expect(doc.failed_checks.some((id) => id.startsWith("AT-")), nom).to.equal(false);
      // V-6 : un contrôle réussi n'a que des vérifications réussies, hors piece_hors_dossier et vérifications sans effet.
      // Révision 0.2 : une vérification K- non exécutée est sans effet sur le statut de son contrôle (EX-5.7, EX-5.8).
      const sansEffet = new Set(["T-11", "R-3", "R-10", "R-11", "N-3", "N-4"]);
      for (const c of doc.controls.filter((x) => x.status === "reussi")) {
        for (const id of c.checks) {
          const v = doc.checks.find((x) => x.id === id);
          // Révision 0.3 : une AT- est sans effet sur le statut de son contrôle, quel que soit son statut (EX-5.11, V-6).
          if (v.status !== "reussi") expect(id.startsWith("AT-") || (v.status === "non_execute" && (v.reason === "piece_hors_dossier" || sansEffet.has(id) || id.startsWith("K-"))), `${nom} : ${id} dans le contrôle ${c.number} réussi`).to.equal(true);
        }
      }
      const faits = { 4: "timestamp", 5: "bitcoin", 6: "recorder_keys", 7: "approval", 8: "registry" };
      for (const [n, cle] of Object.entries(faits)) expect(doc.facts[cle] !== null, `${nom} : facts.${cle}`).to.equal(doc.controls[Number(n) - 1].status === "reussi");
      // Révision 0.3 (EX-A.19, EX-A.21) : statuts des AT- et rétention de l'attestation ; facts.perimeter toujours écrit.
      expect(doc.facts, nom).to.have.property("perimeter");
      expect(doc.checks.filter((c) => c.id.startsWith("AT-")).map((c) => ({ id: c.id, status: c.status, reason: c.reason })), nom).to.deep.equal(a.perimeter_checks ?? []);
      expect(doc.facts.perimeter !== null, nom).to.equal(a.perimeter_retained === true);
    }
  });

  it("en anglais, les statuts, le verdict et l'énoncé sont les mêmes ; la borne est celle de attendu.bound.en (EX-8.3)", function () {
    for (const nom of noms) {
      const { a, args } = argumentsDossier(nom);
      const { doc } = rapportJSON([...args, "--langue", "en"]);
      expect(doc.language).to.equal("en");
      expect(doc.statement, nom).to.deep.equal(a.statement);
      expect(doc.bound, nom).to.equal(a.bound === null ? null : a.bound.en);
      expect(doc.failed_checks, nom).to.deep.equal(a.failed_checks);
    }
  });

  it("rapport lisible du dossier complet, en français et en anglais (section 8.5)", function () {
    const fr = lancer([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    // Complément du 2026-11-23 (CT-6 EX-6.26) : le dossier complet est fait de pièces d'essai, code 3.
    expect(fr.code, fr.stderr).to.equal(3);
    const a = lireJSON(COMPLET, "attendu.json");
    const lignes = fr.stdout.trimEnd().split("\n");
    expect(lignes[0]).to.equal("Vérification hors ligne d'un dossier de preuve NOORTRACE (format v0, CT-1 et CT-6)");
    expect(lignes).to.include("  [réussi]      4  jeton d'horodatage RFC 3161 sur periodHash — selon AC de test CT-6 (unité TSA de test CT-6), au plus tard 2026-11-05T10:00:06Z ; aucun statut qualifié déclaré");
    expect(lignes).to.include("  [réussi]      5  preuve OpenTimestamps et en-têtes Bitcoin — bloc Bitcoin 1001 du réseau regtest, 20 confirmations (réseau d'essai)");
    expect(lignes).to.include("  [réussi]      6  signatures de l'enregistreur — rec-test-01 (événement), rec-test-02 (manifeste), clés fournies par le fichier d'ancres");
    expect(lignes).to.include("  [non exécuté] T-11 [4] statut qualifié déclaré par l'ancre");
    expect(lignes).to.include("  AV-O-3 (O-5) réseau regtest : réseau d'essai, sans valeur de preuve hors des essais");
    expect(lignes).to.include("Résultat      : INCOMPLET — repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-O-3 (O-5), AV-R-4 (R-4), AV-N-1 (N-4)");
    expect(lignes[lignes.length - 1]).to.equal(`Énoncé        : ${a.statement.fr}`);
    const en = lancer([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE, "--langue", "en", "--detail"]);
    expect(en.code).to.equal(3);
    const le = en.stdout.trimEnd().split("\n");
    expect(le[0]).to.equal("Offline verification of a NOORTRACE evidence dossier (format v0, CT-1 and CT-6)");
    expect(le).to.include("Checks:");
    const { doc } = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect(doc.checks).to.have.length(28 + 11 + 7 + 10 + 2);
    expect(le.filter((l) => /^ {2}\[(passed|FAILED|not run)\] +[A-Z]-\d+ /.test(l))).to.have.length(doc.checks.length);
    expect(le).to.include("Result        : INCOMPLETE — rests on test pieces: AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-O-3 (O-5), AV-R-4 (R-4), AV-N-1 (N-4)");
    expect(le[le.length - 1]).to.equal(`Statement     : ${a.statement.en}`);
  });

  it("deux exécutions rendent le même rapport JSON, octet pour octet (V-8)", function () {
    const args = [COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE, "--json"];
    const r1 = lancer(args);
    const r2 = lancer(args);
    expect(r1.stdout).to.equal(r2.stdout);
    expect(r1.stdout.length).to.be.greaterThan(10000);
  });
});

// ---------------------------------------------------------------------------
/** Mention qui suit chaque pièce d'essai nommée par l'énoncé (CT-6 EX-6.8, complément du 2026-11-23). */
const MENTION_FR = " (pièce d'essai, sans valeur de preuve hors des essais)";
const MENTION_EN = " (test piece, no evidential value outside tests)";
/** Pièces d'essai d'un rapport, lues dans les détails d'EX-6.24, sous la forme que construireEnonce et fragmentPerimetre attendent. */
const essaiDe = (doc) => ({
  cles: new Set(doc.warnings.filter((w) => w.id === "AV-N-1" && ["E-8", "P-5", "K-3"].includes(w.check)).map((w) => /^clé d'enregistreur (\S+) \(/.exec(w.detail)[1])),
  approbateurs: new Set(doc.warnings.filter((w) => w.id === "AV-N-2").map((w) => /^approbateur (0x[0-9a-f]+) :/.exec(w.detail)[1])),
  autorites: new Set(doc.warnings.filter((w) => w.id === "AV-T-5").map((w) => /^autorité (.*) : certificat d'essai/.exec(w.detail)[1])),
  registres: new Set(doc.warnings.filter((w) => w.id === "AV-R-4").map((w) => /^registre (\S+) :/.exec(w.detail)[1])),
});

describe("CT-6 : énoncé du dossier complet reconstruit fragment par fragment (EX-6.8, V-5)", function () {
  it("F0 à F8 à partir de evenement.json, du manifeste et des faits des familles rfc3161, ots et registre", function () {
    const ev = lireJSON(COMPLET, "evenement.json");
    const m = lireJSON(COMPLET, "manifeste.json");
    const ph = J.hachageManifeste(m);
    const ts = lireJSON(CT6, "rfc3161", "attendu.json").cases.find((c) => c.token === "jetons/periode-1.der" && c.anchors === "ancres/ancres-test.json" && c.dossier_period_hash === ph).facts;
    const btc = lireJSON(CT6, "ots", "attendu.json").cases.find((c) => c.proof === "preuves/periode-1.ots" && c.headers === "entetes/chaine.json" && c.anchors).facts;
    const reg = lireJSON(CT6, "registre", "attendu.json").jeux_de_parties.find((j) => j.parties === "periode-1" && j.ancres === "ancres-test.json" && j.validateurs_present).facts;
    const instant = (s) => new Date(s * 1000).toISOString().replace(".000Z", "Z");
    const ent = (role) => reg.entries.find((e) => e.role === role);
    const clo = ent("cloture");
    const anc = ent("ancre");
    const insc = reg.entries.find((e) => e.role === "inscription" && e.event.chainKey === anc.event.issuer);
    const cert = reg.certificates[0];
    const n = Math.min(...reg.certificates.map((c) => c.signers.length));
    const fr =
      `L'événement seq ${ev.seq} (hachage ${ev.hash}) du journal ${ev.journal_id} de l'organisation ${ev.org_id}` +
      ` est bien formé, chaîné à ses voisins seq 6 et 8 et inclus dans la période du ${instant(m.period_start)} au ${instant(m.period_end)} close par le manifeste ${ph}` +
      ` ; l'événement est signé par la clé d'enregistreur rec-test-01${MENTION_FR} et le manifeste par la clé rec-test-02${MENTION_FR}, clés fournies par le fichier d'ancres` +
      ` ; l'événement porte l'approbation de la demande ${ev.approval.request_hash} (ticket ${ev.approval.ticket}), signée par ${ev.approval.approvers[0]}${MENTION_FR} et ${ev.approval.approvers[1]}${MENTION_FR} (2 signatures, seuil de ${ev.approval.threshold.required} sur ${ev.approval.threshold.size} du jeu déclaré par le dossier)` +
      ` ; selon ${ts.authority}${MENTION_FR} (unité ${ts.tsu_subject_cn}), le manifeste d'empreinte ${ph} existait au plus tard le ${ts.upper_bound} UTC` +
      ` ; le manifeste d'empreinte ${ph} existait avant la création du bloc Bitcoin ${btc.retained_height} (${btc.block_hash}, réseau ${btc.network}), sous ${btc.confirmations} blocs dont le travail se rattache au point de contrôle ${btc.checkpoint.height} du réviseur ; heure inscrite par le mineur : ${btc.block_time} UTC, précision non garantie par le protocole ; borne sous hypothèse : ${btc.median_bound} UTC (réseau d'essai, sans valeur de preuve hors des essais)` +
      ` ; sur le registre ${reg.chain_id}${MENTION_FR}, la clôture de cette période (organisation ${m.org_id}, journal ${m.journal_id}) figure au bloc ${clo.block_number} (heure déclarée par le bloc : ${clo.block_time} UTC), émise par le contrat PeriodRegistry ${clo.emitter}, et son ancre ${anc.event.fingerprint} au bloc ${anc.block_number} (heure déclarée ${anc.block_time} UTC), émise par AttestationRegistry ${anc.emitter} pour l'émetteur ${anc.event.issuer}, clé de chaîne inscrite au bloc ${insc.block_number} pour la clé d'enregistreur rec-test-02${MENTION_FR}, que le réviseur tient pour la clé de chaîne de rec-test-02${MENTION_FR} ; chacun de ces blocs est signé par ${n} des ${cert.set_size} validateurs du jeu ${cert.valset_hash} que le réviseur déclare (${cert.set_source})` +
      ".";
    const en =
      `Event seq ${ev.seq} (hash ${ev.hash}) of journal ${ev.journal_id} of organisation ${ev.org_id}` +
      ` is well-formed, chained to its neighbours seq 6 and 8 and included in the period from ${instant(m.period_start)} to ${instant(m.period_end)} closed by manifest ${ph}` +
      `; the event is signed by recorder key rec-test-01${MENTION_EN} and the manifest by key rec-test-02${MENTION_EN}, keys given by the anchors file` +
      `; the event carries the approval of request ${ev.approval.request_hash} (ticket ${ev.approval.ticket}), signed by ${ev.approval.approvers[0]}${MENTION_EN} and ${ev.approval.approvers[1]}${MENTION_EN} (2 signatures, threshold ${ev.approval.threshold.required} of ${ev.approval.threshold.size} of the set declared by the dossier)` +
      `; according to ${ts.authority}${MENTION_EN} (unit ${ts.tsu_subject_cn}), the manifest with digest ${ph} existed no later than ${ts.upper_bound} UTC` +
      `; the manifest with digest ${ph} existed before Bitcoin block ${btc.retained_height} (${btc.block_hash}, ${btc.network} network) was created, under ${btc.confirmations} blocks whose work connects to the reviewer's checkpoint ${btc.checkpoint.height}; time written by the miner: ${btc.block_time} UTC, accuracy not guaranteed by the protocol; bound under assumption: ${btc.median_bound} UTC (test network, no evidential value outside tests)` +
      `; on registry ${reg.chain_id}${MENTION_EN}, the closing of this period (organisation ${m.org_id}, journal ${m.journal_id}) is in block ${clo.block_number} (time declared by the block: ${clo.block_time} UTC), emitted by contract PeriodRegistry ${clo.emitter}, and its anchor ${anc.event.fingerprint} in block ${anc.block_number} (declared time ${anc.block_time} UTC), emitted by AttestationRegistry ${anc.emitter} for issuer ${anc.event.issuer}, chain key registered in block ${insc.block_number} for recorder key rec-test-02${MENTION_EN}, which the reviewer holds as the chain key of rec-test-02${MENTION_EN}; each of these blocks is signed by ${n} of the ${cert.set_size} validators of set ${cert.valset_hash} declared by the reviewer (${cert.set_source})` +
      ".";
    const a = lireJSON(COMPLET, "attendu.json");
    expect(a.statement.fr).to.equal(fr);
    expect(a.statement.en).to.equal(en);
    // Les faits du rapport sont ceux des familles.
    const { doc } = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect(doc.facts.timestamp).to.deep.equal(ts);
    expect(doc.facts.bitcoin).to.deep.equal(btc);
    expect(doc.facts.registry).to.deep.equal(reg);
    expect(doc.facts.recorder_keys).to.deep.equal({ event_key_id: "rec-test-01", manifest_key_id: "rec-test-02", source: "ancres", event_key_source: "ancres", manifest_key_source: "ancres" });
    expect(doc.controls.map((c) => c.anchors_used)).to.deep.equal([[], [], [], ["/tsa_authorities/0", "/revocation/crls/0"], ["/bitcoin"], ["/recorders/0", "/recorders/1"], [], ["/registry", "/registry/validator_sets/0", "/recorders/1"]]);
  });

  it("F7 et la borne : sans ancres, sans en-têtes, preuve en attente ; provenance « registre » des clés", function () {
    const sansAncres = lireJSON(DOSSIERS, "valide-seq-7-complet-sans-ancres", "attendu.json");
    expect(sansAncres.statement.fr).to.match(/, clés déclarées par le dossier ; .* ; ce dossier ne prouve rien sur sa date \(contrôles 4 et 5\) ni sur son inscription au registre \(contrôle 8\)\.$/);
    expect(sansAncres.statement.en).to.match(/; this dossier proves nothing about its date \(controls 4 and 5\) or its registration in the registry \(control 8\)\.$/);
    expect(sansAncres.bound).to.deep.equal({ fr: "verdict borné : contrôle 4 non exécuté (ancre_absente), contrôle 5 non exécuté (ancre_absente), contrôle 8 non exécuté (ancre_absente)", en: "bounded verdict: control 4 not run (ancre_absente), control 5 not run (ancre_absente), control 8 not run (ancre_absente)" });
    const sansEntetes = lireJSON(DOSSIERS, "valide-seq-7-complet-sans-entetes", "attendu.json");
    expect(sansEntetes.statement.fr).to.match(/ ; ce dossier ne prouve rien sur un ancrage dans Bitcoin \(contrôle 5\)\.$/);
    expect(sansEntetes.statement.fr).to.include("existait au plus tard le 2026-11-05T10:00:06Z UTC ; sur le registre");
    expect(sansEntetes.bound.fr).to.equal("verdict borné : contrôle 5 non exécuté (partie_absente)");
    const attente = lireJSON(DOSSIERS, "non-execute-o7-en-attente", "attendu.json");
    expect(attente.bound.fr).to.equal("verdict borné : contrôle 5 non exécuté (partie_absente)");
    const profondeur = lireJSON(DOSSIERS, "non-execute-o6-profondeur", "attendu.json");
    expect(profondeur.bound.fr).to.equal("verdict borné : contrôle 5 non exécuté (ancre_absente)");
    const qualifie = lireJSON(DOSSIERS, "valide-t11-qualification-declaree", "attendu.json");
    expect(qualifie.statement.fr).to.include(" ; horodatage qualifié eIDAS selon le réviseur (déclaration de test, sans valeur) ; le manifeste d'empreinte");
    expect(qualifie.statement.en).to.include("; eIDAS qualified timestamp according to the reviewer (déclaration de test, sans valeur); the manifest with digest");
    expect(qualifie.not_executed).to.deep.equal([{ id: "A-4", reason: "piece_hors_dossier" }]);
    const registre = lireJSON(DOSSIERS, "valide-provenance-registre", "attendu.json");
    expect(registre.statement.fr).to.include("clés inscrites au registre ;");
    expect(registre.statement.fr).to.include("clé de chaîne inscrite au bloc");
    expect(registre.statement.fr).to.not.include("que le réviseur tient pour la clé de chaîne");
    expect(registre.statement.en).to.include("keys registered in the registry;");
    const { doc } = rapportJSON(argumentsDossier("valide-provenance-registre").args);
    expect(doc.checks.map((c) => c.id)).to.not.include.members(["N-3"]);
    expect(doc.checks.map((c) => c.id)).to.not.include("N-4");
    expect(doc.facts.recorder_keys.source).to.equal("registre");
  });

  it("énoncé d'un dossier invalide : I0, I1, I2 (EX-6.9)", function () {
    expect(lireJSON(DOSSIERS, "invalide-t2-jeton-autre-manifeste", "attendu.json").statement).to.deep.equal({
      fr: "Dossier invalide : vérification(s) en échec : T-2 ; le vérificateur n'affirme rien sur cet événement.",
      en: "Invalid dossier: failed check(s): T-2; the verifier asserts nothing about this event.",
    });
    expect(lireJSON(DOSSIERS, "invalide-r6-entete-modifie", "attendu.json").statement).to.deep.equal({
      fr: "Dossier invalide : vérification(s) en échec : R-6 ; vérification(s) non exécutée(s) sans raison admise : R-8, R-9 ; le vérificateur n'affirme rien sur cet événement.",
      en: "Invalid dossier: failed check(s): R-6; check(s) not run without an admitted reason: R-8, R-9; the verifier asserts nothing about this event.",
    });
  });
});

// ---------------------------------------------------------------------------
describe("CT-6 : compatibilité avec les dossiers de CT-1 (EX-6.14, V-7)", function () {
  this.timeout(120_000);
  const racine = path.join(CT1, "dossiers");
  const noms = fs.readdirSync(racine).sort();
  const lireDossier = (rep) => Object.fromEntries(fs.readdirSync(rep).filter((f) => V.FICHIERS_DOSSIER.includes(f)).map((f) => [f, fs.readFileSync(path.join(rep, f))]));
  const ancres = V.controlerAncres(fs.readFileSync(ANCRES_TEST), SCHEMAS);

  // Dossiers de la révision 0.5 de CT-1 : vérifiés comme les soixante-dix autres, dans leur propre cas de test
  // (le titre du premier est cité mot pour mot par le plan de tests de CT-9, TV-7).
  const REVISION_05 = ["invalide-a1-autre-raison", "invalide-appel-sans-approbation", "invalide-decision-effets", "invalide-demande-effets", "invalide-index-autre-journal", "invalide-marque-ordre-octets", "invalide-partie-manquante", "invalide-partie-trop-grande", "invalide-profondeur-129", "invalide-raison-blancs", "invalide-redaction-blancs", "invalide-redaction-vide", "invalide-seq-chaine", "invalide-signature-en-trop", "invalide-substitut-octets", "invalide-utf8-voisins", "valide-at1-inscription-date-inexistante", "valide-profondeur-128"];
  // Compléments de la révision 0.5 (passages tranchés après l'alignement des implémentations), dont une entrée en code 2.
  // Dossiers de la revue de sécurité de l'étape 8 (INDEX de ct-1 : membre toString, A-3 sur jeu ou signatures vides).
  const REVUE_ETAPE8 = ["invalide-a3-approbations-vide", "invalide-a3-approval-vide", "invalide-a3-sans-approbateurs", "invalide-a3-sans-jeu", "invalide-a3-sans-membres", "invalide-a3-sans-signatures", "invalide-membre-tostring"];
  const COMPLEMENTS_05 = ["illisible-index-non-json", "invalide-approbations-declaree-manquante", "invalide-approval-nombre", "invalide-demande-non-objet", "invalide-evenement-nul-autres-echecs", "invalide-k6-voisins-nul-seq-9", "invalide-outil-nombre", "invalide-voisin-absent", "invalide-voisin-nombre"];
  const compatibilite = (liste) => {
    for (const nom of liste) {
        const a = lireJSON(racine, nom, "attendu.json");
        // Entrée inutilisable (CT-1 §11.5, révision 0.5) : la bibliothèque lève DossierInutilisable, que la ligne de
        // commande rend en code 2, type dossier_illisible.
        if (a.exit_code === 2) {
          expect(() => V.verifierDossierComplet({ fichiers: lireDossier(path.join(racine, nom)), schemas: SCHEMAS, ancres }), nom).to.throw(J.DossierInutilisable);
          const r = spawnSync(process.execPath, [path.join(PROJECT_ROOT, "scripts", "verify", "dossier.mjs"), path.join(racine, nom), "--json"], { encoding: "utf8" });
          expect([r.status, JSON.parse(r.stdout).error.kind], nom).to.deep.equal([2, a.error_kind]);
          continue;
        }
        const avecPartie = fs.existsSync(path.join(racine, nom, "points-de-controle.json"));
        const avecAttestation = fs.existsSync(path.join(racine, nom, "attestation-perimetre.json"));
        const attendusIds = [...J.CONTROLES_DOSSIER.map((c) => c.id).filter((id) => avecPartie || !id.startsWith("K-")), ...(avecAttestation ? ["AT-1", "AT-2", "AT-3", "AT-4", "AT-5", "AT-6", "AT-7"] : [])];
        for (const avec of [null, ancres]) {
          const corps = V.verifierDossierComplet({ fichiers: lireDossier(path.join(racine, nom)), schemas: SCHEMAS, ancres: avec });
          const etiquette = `${nom}${avec ? " (ancres-test.json)" : ""}`;
          // Complément du 2026-11-23 (CT-6 EX-6.26) : chaque dossier de CT-1 est signé par rec-test-01 ou rec-test-02,
          // clés d'essai ; `valide` (CT-1 §11.5) dit qu'aucune vérification n'échoue, et le code est alors 3, non 0,
          // le rapport disant pourquoi (EX-8.12).
          expect(corps.exit_code, etiquette).to.equal(a.valide ? 3 : 1);
          expect(corps.verdict, etiquette).to.equal(a.valide ? "incomplet" : "invalide");
          // Complément du 2026-12-27 (EX-6.26) : sans ancres, les clés d'enregistreur viennent du dossier seul.
          expect(corps.incomplete_reasons, etiquette).to.deep.equal(!a.valide ? [] : avec ? ["piece_essai"] : ["piece_essai", "confiance_non_ancree"]);
          if (a.valide) expect(corps.warnings.some((w) => V.estAvertissementEssai(w.id)), etiquette).to.equal(true);
          expect(corps.failed_checks, etiquette).to.deep.equal(a.controles_en_echec);
          // invalide-raison-blancs (révision 0.5 de CT-1) déclare jeton-rfc3161.der absent sous une raison de blancs, autre que
          // « hors périmètre CT-1 » : le contrôle 4 est non exécuté, partie_absente (EX-4.3) ; D-2 rend le dossier invalide.
          for (const n of [4, 5, 8]) expect([corps.controls[n - 1].status, corps.controls[n - 1].reason], `${etiquette} contrôle ${n}`).to.deep.equal(["non_execute", nom === "invalide-raison-blancs" && n === 4 ? "partie_absente" : "hors_perimetre_version"]);
          expect(corps.checks.filter((c) => /^[TOR]-/.test(c.id)), etiquette).to.deep.equal([]);
          expect(corps.checks.find((c) => c.id === "N-4"), etiquette).to.equal(undefined);
          if (!avec) expect(corps.checks.find((c) => c.id === "N-3"), etiquette).to.equal(undefined);
          else expect(corps.checks.find((c) => c.id === "N-3")?.status ?? "absente", etiquette).to.not.equal("echoue");
          expect(corps.checks.filter((c) => c.id !== "N-3").map((c) => c.id), etiquette).to.deep.equal(attendusIds);
          // Révision 0.4 de CT-1 : statuts des AT- et avertissements AV-AT- de attendu.json.
          expect(corps.checks.filter((c) => c.id.startsWith("AT-")).map((c) => ({ id: c.id, status: c.status, reason: c.reason })), etiquette).to.deep.equal(a.perimeter_checks ?? []);
          expect(corps.warnings.filter((w) => w.id.startsWith("AV-AT-")).map((w) => w.id), etiquette).to.deep.equal(a.warnings ?? []);
          // K-7 à K-9 (ancres du point) ne s'exécutent que sur une ancre présente : les dossiers de CT-1 n'en portent pas.
          for (const c of corps.checks.filter((x) => ["K-7", "K-8", "K-9"].includes(x.id))) {
            expect(c.status, `${etiquette} ${c.id}`).to.equal("non_execute");
            expect(["partie_absente", "prerequis_en_echec"], `${etiquette} ${c.id}`).to.include(c.reason);
          }
        }
    }
  };

  it("les soixante-dix dossiers (quarante de la version 0.2, dix de la révision 0.3 et vingt de la révision 0.4), sans ancres et avec ancres-test.json : même code et mêmes vérifications en échec ; 4, 5, 8 hors_perimetre_version ; N-3 jamais en échec ; K-1 à K-9 seulement avec la partie points-de-controle.json, AT-1 à AT-7 seulement avec la partie attestation-perimetre.json", function () {
    const anciens = noms.filter((n) => !REVISION_05.includes(n) && !COMPLEMENTS_05.includes(n) && !REVUE_ETAPE8.includes(n));
    expect(anciens).to.have.length(70);
    compatibilite(anciens);
  });

  it("révision 0.5 de CT-1 : les dix-huit dossiers nouveaux, mêmes exigences que les soixante-dix (invalide-raison-blancs : contrôle 4 partie_absente, sa raison n'étant pas « hors périmètre CT-1 »)", function () {
    expect(noms.filter((n) => REVISION_05.includes(n))).to.deep.equal(REVISION_05);
    compatibilite(REVISION_05);
  });

  it("révision 0.5 de CT-1, compléments : les neuf dossiers des passages tranchés après l'alignement, mêmes exigences ; illisible-index-non-json en code 2 (dossier_illisible)", function () {
    expect(noms.filter((n) => COMPLEMENTS_05.includes(n))).to.deep.equal(COMPLEMENTS_05);
    expect(noms.filter((n) => !REVISION_05.includes(n) && !COMPLEMENTS_05.includes(n) && !REVUE_ETAPE8.includes(n))).to.have.length(70);
    compatibilite(COMPLEMENTS_05);
  });

  it("revue de sécurité de l'étape 8 : les sept dossiers nouveaux de ct-1 (membre toString, A-3 sur jeu, membres, approbateurs, approval ou signatures vides), mêmes exigences que les soixante-dix", function () {
    expect(noms.filter((n) => REVUE_ETAPE8.includes(n))).to.deep.equal(REVUE_ETAPE8);
    expect(noms).to.have.length(70 + REVISION_05.length + COMPLEMENTS_05.length + REVUE_ETAPE8.length);
    compatibilite(REVUE_ETAPE8);
  });

  it("dossier complet et invalide-hash-faux : les exemples des sections 8.5 et 8.6 sont la sortie réelle (chemins abrégés en …/, version de Node exceptée)", function () {
    const md = fs.readFileSync(path.join(SPEC, "CT-6-verificateur.md"), "utf8");
    const abreger = (t) => t.split(PROJECT_ROOT.replace(/\/$/, "") + "/").join("…/");
    const normaliser = (t) => abreger(t).trimEnd().split("\n").map((l) => l.replace(/\(node v[0-9.]+\)$/, "(node)"));
    const relatifs = ["spec/vecteurs/ct-6/dossiers/valide-seq-7-complet", "--ancres", "spec/vecteurs/ct-6/ancres/ancres-test.json", "--entetes-bitcoin", "spec/vecteurs/ct-6/ots/entetes/chaine.json"];
    for (const args of [relatifs, [...relatifs, "--langue", "en"], ["spec/vecteurs/ct-1/dossiers/invalide-hash-faux"]]) {
      const commande = `$ node scripts/verify/dossier.mjs ${args.join(" ")}\n`;
      const bloc = md.split("```text\n" + commande)[1].split("\n$ echo $?\n");
      const r = lancer(args);
      expect(normaliser(r.stdout), commande).to.deep.equal(normaliser(bloc[0]));
      expect(String(r.code), commande).to.equal(bloc[1].split("\n")[0]);
    }
    // 8.6 : le premier exemple JSON est le rapport du dossier complet.
    const exemple = JSON.parse(/<!-- schema: rapport-verification -->\n```json\n([\s\S]*?)\n```/.exec(md)[1]);
    const { doc } = rapportJSON(relatifs);
    const sansRuntime = (d) => ({ ...JSON.parse(abreger(JSON.stringify(d))), verifier: { ...d.verifier, runtime: null } });
    expect(sansRuntime(exemple)).to.deep.equal(sansRuntime(doc));
  });

  it("chaque exemple JSON annoté <!-- schema: … --> de CT-6 est conforme à son schéma", function () {
    const md = fs.readFileSync(path.join(SPEC, "CT-6-verificateur.md"), "utf8");
    const exemples = [...md.matchAll(/<!-- schema: ([a-z-]+) -->\n```json\n([\s\S]*?)\n```/g)];
    expect(exemples.length).to.be.at.least(5);
    for (const [, nom, texte] of exemples) {
      const id = Object.keys(SCHEMAS).find((k) => k.endsWith(`/${nom}.schema.json`));
      expect(id, nom).to.be.a("string");
      expect(J.validerSchema(JSON.parse(texte), SCHEMAS[id], { registre: SCHEMAS }), nom).to.deep.equal([]);
    }
  });

  it("valide-seq-7 : le rapport lisible est celui de l'exemple de la section 8.5, ligne pour ligne (hors environnement et chemin)", function () {
    const md = fs.readFileSync(path.join(SPEC, "CT-6-verificateur.md"), "utf8");
    const bloc = md.split("$ node scripts/verify/dossier.mjs spec/vecteurs/ct-1/dossiers/valide-seq-7\n")[1].split("\n$ echo $?")[0];
    const r = lancer([path.join(racine, "valide-seq-7")]);
    // Complément du 2026-11-23 (CT-6 EX-6.26) : clés et approbateurs d'essai, code 3 ; la ligne « Résultat » le dit.
    expect(r.code).to.equal(3);
    // Complément du 2026-12-27 (EX-6.26) : vérifié sans ancres, il dit aussi que ses clés viennent du dossier seul.
    expect(r.stdout).to.include("\nRésultat      : INCOMPLET — repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5) ; confiance non ancrée par le réviseur : clé d'enregistreur prise dans le dossier, non dans les ancres\n");
    const normaliser = (t) => t.trimEnd().split("\n").map((l) => l.replace(/^(Vérificateur {2}: scripts\/verify\/dossier\.mjs 0\.1\.0) \(node v[0-9.]+\)$/, "$1 (node)").replace(/^(Répertoire {4}: ).*$/, "$1…"));
    expect(normaliser(r.stdout)).to.deep.equal(normaliser(bloc));
    const exige = lancer([path.join(racine, "valide-seq-7"), "--exiger", "4,5,8"]);
    expect(exige.code).to.equal(3);
    // EX-8.6, point 11 : l'exigence non remplie d'abord, les pièces d'essai ensuite.
    expect(exige.stdout).to.include("Résultat      : INCOMPLET — contrôle(s) exigé(s) non réussi(s) : 4, 5, 8 ; repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5) ; confiance non ancrée par le réviseur : clé d'enregistreur prise dans le dossier, non dans les ancres\n");
    expect(exige.stdout.split("\n").find((l) => l.startsWith("Énoncé"))).to.equal(r.stdout.split("\n").find((l) => l.startsWith("Énoncé")));
  });

  it("contrôle 7 non exécuté (partie_absente) pour un événement sans approbation ; --exiger tous sur le dossier complet de pièces d'essai : code 3 (EX-6.25)", function () {
    // Dossier CT-1 de l'événement seq 3 du journal de référence (documents.search, sans approbation), assemblé par journal.mjs.
    const evs = lireJSON(CT1, "journal-valide", "evenements.json");
    const m = lireJSON(CT1, "manifestes", "periode-1.json");
    const { fichiers } = J.assemblerDossier({ evenement: evs[2], previous: evs[1], next: evs[3], hashesPeriode: evs.filter((e) => e.seq >= m.first_seq && e.seq <= m.last_seq).map((e) => e.hash), manifeste: m, manifesteSig: lireJSON(CT1, "manifestes", "periode-1.sig"), cles: lireJSON(CT1, "journal-valide", "cles.json"), generated_at: "2026-11-06T08:30:00.000Z" });
    const rep = tmp("noortrace-ct6-sans-approbation-");
    for (const [f, contenu] of Object.entries(fichiers)) fs.writeFileSync(path.join(rep, f), contenu);
    const { code, doc } = rapportJSON([rep]);
    // Code 3 : signé par rec-test-01, clé d'essai (EX-6.26) ; rien n'échoue, aucune exigence.
    expect([code, doc.verdict, doc.incomplete_reasons, doc.failed_checks]).to.deep.equal([3, "incomplet", ["piece_essai", "confiance_non_ancree"], []]);
    expect([doc.controls[6].status, doc.controls[6].reason, doc.controls[6].summary]).to.deep.equal(["non_execute", "partie_absente", "approbations.json absent (aucune approbation liée)"]);
    expect(doc.checks.filter((c) => ["A-2", "A-3", "A-4"].includes(c.id)).map((c) => c.reason)).to.deep.equal(["partie_absente", "partie_absente", "partie_absente"]);
    expect(doc.statement.fr).to.equal(
      `L'événement seq 3 (hachage ${evs[2].hash}) du journal ${evs[2].journal_id} de l'organisation ${evs[2].org_id} est bien formé, chaîné à ses voisins seq 2 et 4 et inclus dans la période du 2026-11-05T09:00:00Z au 2026-11-05T10:00:00Z close par le manifeste ${J.hachageManifeste(m)} ; l'événement est signé par la clé d'enregistreur rec-test-01${MENTION_FR} et le manifeste par la clé rec-test-02${MENTION_FR}, clés déclarées par le dossier ; ce dossier ne prouve rien sur sa date (contrôles 4 et 5), sur une approbation (contrôle 7) ni sur son inscription au registre (contrôle 8).`,
    );
    expect(doc.statement.en).to.match(/; this dossier proves nothing about its date \(controls 4 and 5\), an approval \(control 7\) or its registration in the registry \(control 8\)\.$/);
    expect(doc.bound).to.equal("verdict borné : contrôle 4 non exécuté (hors_perimetre_version), contrôle 5 non exécuté (hors_perimetre_version), contrôle 7 non exécuté (partie_absente), contrôle 8 non exécuté (hors_perimetre_version)");
    expect(doc.facts.approval).to.equal(null);
    fs.rmSync(rep, { recursive: true, force: true });
    const tous = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE, "--exiger", "tous"]);
    // Complément du 2026-11-19 (CT-6 EX-6.25) : les huit contrôles réussissent, mais 4 à 8 reposent sur des pièces d'essai.
    expect([tous.code, tous.doc.verdict, tous.doc.controls.every((c) => c.status === "reussi")]).to.deep.equal([3, "incomplet", true]);
    expect(tous.doc.inputs.required_controls).to.deep.equal([1, 2, 3, 4, 5, 6, 7, 8]);
    // EX-8.12 : les deux raisons, dans cet ordre.
    expect(tous.doc.incomplete_reasons).to.deep.equal(["exigence_non_remplie", "piece_essai"]);
    const sansEntetes = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--exiger", "5"]);
    expect([sansEntetes.code, sansEntetes.doc.verdict, sansEntetes.doc.incomplete_reasons]).to.deep.equal([3, "incomplet", ["exigence_non_remplie", "piece_essai"]]);
  });
});

// ---------------------------------------------------------------------------
describe("CT-6 : entrées inutilisables (code 2) et limites", function () {
  this.timeout(120_000);

  it("usage, dossier, fichier d'ancres, fichier d'en-têtes, second manifeste : code 2, type et vérification N- nommés", function () {
    const rep = tmp("noortrace-ct6-entrees-");
    const ecrire = (nom, contenu) => {
      const f = path.join(rep, nom);
      fs.writeFileSync(f, contenu);
      return f;
    };
    const ancres = lireJSON(ANCRES_TEST);
    const recouvrement = { ...ancres, registry: { ...ancres.registry, validator_sets: [ancres.registry.validator_sets[0], { ...ancres.registry.validator_sets[0], from_height: 5 }] } };
    const doublon = { ...ancres, recorders: [ancres.recorders[0], ancres.recorders[0]] };
    const pemCasse = { ...ancres, tsa_authorities: [{ ...ancres.tsa_authorities[0], certificate: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" }] };
    const cas = [
      [[COMPLET, "--inconnue"], "usage", null],
      [[COMPLET, "--langue", "de"], "usage", null],
      [[COMPLET, "--exiger", "0"], "usage", null],
      [[COMPLET, "--ancres", ANCRES_TEST, "--ancres", ANCRES_TEST], "usage", null],
      [[COMPLET, COMPLET], "usage", null],
      [[path.join(rep, "absent")], "dossier_illisible", null],
      [[rep], "dossier_illisible", null],
      [[COMPLET, "--ancres", path.join(rep, "nulle-part.json")], "ancres_inutilisables", "N-1"],
      [[COMPLET, "--ancres", ecrire("pas-json.json", "{ ")], "ancres_inutilisables", "N-1"],
      [[COMPLET, "--ancres", CHAINE], "ancres_inutilisables", "N-1"],
      [[COMPLET, "--ancres", ecrire("recouvrement.json", JSON.stringify(recouvrement))], "ancres_inutilisables", "N-1"],
      [[COMPLET, "--ancres", ecrire("doublon.json", JSON.stringify(doublon))], "ancres_inutilisables", "N-1"],
      [[COMPLET, "--ancres", ecrire("pem.json", JSON.stringify(pemCasse))], "ancres_inutilisables", "N-1"],
      [[COMPLET, "--entetes-bitcoin", ANCRES_TEST], "entree_illisible", "N-2"],
      [[COMPLET, "--entetes-bitcoin", ecrire("trop-entetes.json", JSON.stringify({ version: 0, network: "regtest", start_height: 0, source: "x", headers: Array(200001).fill("0x") }))], "taille_depassee", "N-2"],
      [[COMPLET, "--second-manifeste", ANCRES_TEST], "entree_illisible", null],
      [[COMPLET, "--pieces", ANCRES_TEST], "entree_illisible", null],
      [[COMPLET, "--schemas", path.join(rep, "nulle-part")], "schemas_illisibles", null],
    ];
    for (const [args, kind, check] of cas) {
      const r = lancer([...args, "--json"]);
      expect(r.code, args.join(" ")).to.equal(2);
      const doc = JSON.parse(r.stdout);
      expect(J.validerSchema(doc, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS }), args.join(" ")).to.deep.equal([]);
      expect([doc.verdict, doc.error.kind, doc.error.check], args.join(" ")).to.deep.equal([null, kind, check]);
      expect(r.stderr, args.join(" ")).to.match(/^Erreur : /);
      expect(lancer(args).stdout, `${args.join(" ")} : rien sur la sortie standard sans --json`).to.equal("");
    }
    const anglais = lancer([path.join(rep, "absent"), "--langue", "en"]);
    expect([anglais.code, anglais.stderr]).to.deep.equal([2, `Error: unreadable directory (${path.join(rep, "absent")}): ENOENT: no such file or directory, scandir '${path.join(rep, "absent")}'\n`]);
    expect(lancer(["--aide"]).code).to.equal(0);
    expect(lancer(["--help", "--langue", "en"]).stdout).to.match(/^Usage:/);
    const version = lancer(["--version"]);
    expect(version.code).to.equal(0);
    expect(version.stdout).to.match(/^scripts\/verify\/dossier\.mjs 0\.1\.0 \(node v/);
    expect(version.stdout).to.include("https://noortrace.example/schemas/v0/rapport-verification.schema.json SHA-256 0x");
    fs.rmSync(rep, { recursive: true, force: true });
  });

  it("une partie au-delà de sa limite ou trop imbriquée est inexploitable : sa vérification échoue, sans lecture au-delà (EX-4.11, EX-4.13)", function () {
    const rep = tmp("noortrace-ct6-limites-");
    for (const f of fs.readdirSync(COMPLET)) if (f !== "attendu.json") fs.copyFileSync(path.join(COMPLET, f), path.join(rep, f));
    fs.writeFileSync(path.join(rep, "jeton-rfc3161.der"), Buffer.alloc(V.LIMITES.jeton + 1));
    fs.writeFileSync(path.join(rep, "preuve.ots"), Buffer.alloc(V.LIMITES.ots + 1));
    fs.writeFileSync(path.join(rep, "voisins.json"), "[".repeat(200) + "]".repeat(200));
    const { code, doc } = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect(code).to.equal(1);
    expect(doc.failed_checks).to.deep.equal(["D-2", "C-1", "T-1", "O-1"]);
    expect(doc.checks.find((c) => c.id === "T-1").detail).to.equal(`jeton-rfc3161.der : fichier de ${V.LIMITES.jeton + 1} octets, au-delà de la limite de ${V.LIMITES.jeton} octets ; la partie est inexploitable`);
    expect(doc.checks.find((c) => c.id === "C-1").detail).to.match(/imbrication JSON de plus de 128 niveaux/);
    expect(doc.checks.filter((c) => /^T-/.test(c.id) && c.id !== "T-1").every((c) => c.reason === "prerequis_en_echec")).to.equal(true);
    fs.rmSync(rep, { recursive: true, force: true });
  });

  // Révision 0.4 (EX-4.11, point 1) : ce test figeait l'échec de O-1 en plus de D-2 ; D-2 seule échoue désormais,
  // et la vérification qui porte la partie n'est pas exécutée (prerequis_en_echec), comme son contrôle.
  it("une partie déclarée présente mais absente du répertoire : D-2 seule échoue ; O-1 (ou R-1, R-3) et son contrôle ne sont pas exécutés (EX-4.11, point 1)", function () {
    const rep = tmp("noortrace-ct6-manquante-");
    for (const f of fs.readdirSync(COMPLET)) if (!["attendu.json", "preuve.ots"].includes(f)) fs.copyFileSync(path.join(COMPLET, f), path.join(rep, f));
    const { code, doc } = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect(code).to.equal(1);
    expect(doc.failed_checks).to.deep.equal(["D-2"]);
    expect([doc.checks.find((c) => c.id === "O-1").status, doc.checks.find((c) => c.id === "O-1").reason]).to.deep.equal(["non_execute", "prerequis_en_echec"]);
    expect(doc.checks.find((c) => c.id === "O-1").detail).to.equal("preuve.ots déclaré présent mais absent du répertoire (D-2)");
    expect([doc.controls[4].status, doc.controls[4].reason]).to.deep.equal(["non_execute", "prerequis_en_echec"]);
    // validateurs.json manquante : R-3 non exécutée (prerequis_en_echec), sans effet sur le contrôle 8 ; registre.json manquante : R-1 non exécutée.
    fs.copyFileSync(path.join(COMPLET, "preuve.ots"), path.join(rep, "preuve.ots"));
    fs.rmSync(path.join(rep, "validateurs.json"));
    const v = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]).doc;
    expect([v.failed_checks, v.checks.find((c) => c.id === "R-3").reason, v.controls[7].status]).to.deep.equal([["D-2"], "prerequis_en_echec", "reussi"]);
    fs.rmSync(path.join(rep, "registre.json"));
    const r = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]).doc;
    expect([r.failed_checks, r.checks.find((c) => c.id === "R-1").reason, r.controls[7].status, r.controls[7].reason]).to.deep.equal([["D-2"], "prerequis_en_echec", "non_execute", "prerequis_en_echec"]);
    fs.rmSync(rep, { recursive: true, force: true });
  });

  it("révision 0.4 : partie au-delà de sa limite (D-2 ne la compare pas), index de plus de 1 Mio (D-1, code 1), index sans forme canonique (E-2, code 1), index contraire à son schéma (D-1, rien d'autre au rapport)", function () {
    const rep = tmp("noortrace-ct6-index-");
    const copier = () => {
      for (const f of fs.readdirSync(rep)) fs.rmSync(path.join(rep, f));
      for (const f of fs.readdirSync(COMPLET)) if (f !== "attendu.json") fs.copyFileSync(path.join(COMPLET, f), path.join(rep, f));
    };
    copier();
    fs.writeFileSync(path.join(rep, "jeton-rfc3161.der"), Buffer.alloc(V.LIMITES.jeton + 1));
    let doc = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]).doc;
    expect(doc.failed_checks).to.deep.equal(["T-1"], "le SHA-256 d'une partie au-delà de sa limite n'est pas comparé par D-2 (EX-4.11, point 2)");
    const sansLaPartie = (d) => {
      expect(d.checks.map((c) => c.id), "aucune vérification T-, O-, R-, N-, K- ni AT- au rapport").to.deep.equal(J.CONTROLES_DOSSIER.map((c) => c.id).filter((id) => !id.startsWith("K-")));
      expect(d.absent_parts).to.deep.equal([]);
    };
    copier();
    const index = fs.readFileSync(path.join(rep, "dossier.json"), "utf8");
    fs.writeFileSync(path.join(rep, "dossier.json"), index.slice(0, -1) + " ".repeat(1024 * 1024 + 1 - Buffer.byteLength(index)) + "\n");
    let r = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect([r.code, r.doc.failed_checks, r.doc.controls.map((c) => c.status + ":" + c.reason)]).to.deep.equal([1, ["D-1"], Array(8).fill("non_execute:prerequis_en_echec")]);
    sansLaPartie(r.doc);
    fs.writeFileSync(path.join(rep, "dossier.json"), index.replace('"version": 0,', '"version": 0, "version": 0,'));
    r = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect([r.code, r.doc.failed_checks, r.doc.controls.map((c) => c.status)]).to.deep.equal([1, ["E-2"], ["echoue", ...Array(7).fill("non_execute")]]);
    sansLaPartie(r.doc);
    fs.writeFileSync(path.join(rep, "dossier.json"), index.replace('"version": 0,', '"version": 0, "extra": 1,'));
    r = rapportJSON([rep, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect([r.code, r.doc.failed_checks]).to.deep.equal([1, ["D-1"]]);
    sansLaPartie(r.doc);
    fs.rmSync(rep, { recursive: true, force: true });
  });

  it("révision 0.4 (EX-4.17, EX-4.12 point 3) : lien symbolique pour --ancres, --entetes-bitcoin, --second-manifeste, dossier.json ou une pièce : code 2 ; partie liée : absente (D-2) ; second manifeste sans forme canonique : code 2", function () {
    const rep = tmp("noortrace-ct6-liens-");
    const d = path.join(rep, "dossier");
    fs.mkdirSync(d);
    for (const f of fs.readdirSync(COMPLET)) if (f !== "attendu.json") fs.copyFileSync(path.join(COMPLET, f), path.join(d, f));
    fs.symlinkSync(ANCRES_TEST, path.join(rep, "ancres.json"));
    fs.symlinkSync(CHAINE, path.join(rep, "entetes.json"));
    fs.symlinkSync(path.join(COMPLET, "manifeste.json"), path.join(rep, "manifeste.json"));
    const cas = [[["--ancres", path.join(rep, "ancres.json")], "ancres_inutilisables"], [["--entetes-bitcoin", path.join(rep, "entetes.json")], "entree_illisible"], [["--second-manifeste", path.join(rep, "manifeste.json")], "entree_illisible"]];
    for (const [args, kind] of cas) {
      const r = lancer([d, ...args, "--json"]);
      expect([r.code, JSON.parse(r.stdout).error.kind], args[0]).to.deep.equal([2, kind]);
    }
    const ev = J.analyserJSONStrict(fs.readFileSync(path.join(COMPLET, "evenement.json")));
    const pieces = path.join(rep, "pieces");
    fs.mkdirSync(pieces);
    fs.symlinkSync(ANCRES_TEST, path.join(pieces, ev.execution.result.sha256.slice(2)));
    expect(JSON.parse(lancer([d, "--pieces", pieces, "--json"]).stdout).error.kind).to.equal("entree_illisible");
    const m = fs.readFileSync(path.join(COMPLET, "manifeste.json"), "utf8");
    fs.writeFileSync(path.join(rep, "second.json"), m.replace('"version": 0,', '"version": 0, "version": 0,'));
    expect(lancer([d, "--second-manifeste", path.join(rep, "second.json")]).code).to.equal(2);
    fs.rmSync(path.join(d, "chemin.json"));
    fs.symlinkSync(path.join(COMPLET, "chemin.json"), path.join(d, "chemin.json"));
    expect(rapportJSON([d]).doc.failed_checks).to.deep.equal(["D-2"], "une partie qui est un lien compte comme absente");
    fs.rmSync(path.join(d, "dossier.json"));
    fs.symlinkSync(path.join(COMPLET, "dossier.json"), path.join(d, "dossier.json"));
    expect(lancer([d]).code).to.equal(2);
    fs.rmSync(rep, { recursive: true, force: true });
  });

  it("révision 0.4 (EX-A.23, EX-A.24) : codes avec --exiger 4 (exit_code_exiger_4) ; événement prouvé inexploitable : P-1 jamais réussie, contrôles 4, 5, 8 non exécutés, N-4 absente", function () {
    for (const nom of ["invalide-t5-algorithme-inconnu", "valide-t5-cle-ed25519"]) {
      const { a, args } = argumentsDossier(nom);
      expect(lancer([...args.filter((x) => x !== "--json"), "--exiger", "4"]).code, nom).to.equal(a.exit_code_exiger_4);
    }
    expect([lireJSON(DOSSIERS, "invalide-t5-algorithme-inconnu", "attendu.json").exit_code_exiger_4, lireJSON(DOSSIERS, "valide-t5-cle-ed25519", "attendu.json").exit_code_exiger_4]).to.deep.equal([1, 3]);
    for (const nom of ["invalide-evenement-nul-complet", "invalide-evenement-retire-complet"]) {
      const { doc } = rapportJSON(argumentsDossier(nom).args);
      const st = (id) => doc.checks.find((c) => c.id === id);
      expect(["P-1", "T-2", "O-2", "R-9", "R-10"].map((id) => st(id).reason), nom).to.deep.equal(Array(5).fill("prerequis_en_echec"));
      expect([st("N-4"), doc.event, doc.org_id, doc.journal_id], nom).to.deep.equal([undefined, null, null, null]);
      expect([3, 4, 7].map((i) => doc.controls[i].status), nom).to.deep.equal(["non_execute", "non_execute", "non_execute"]);
    }
  });
});

// ---------------------------------------------------------------------------
describe("CT-6 : pièces fournies à part et second manifeste (EX-4.6, EX-4.7)", function () {
  this.timeout(60_000);

  it("--pieces : E-6 vérifie sha256 et length des pièces nommées par leur sha256 ; une pièce altérée fait échouer E-6", function () {
    const dossier = path.join(SPEC, "vecteurs", "ct-2", "evenements", "journal-demo", "dossier-seq-7");
    const pieces = lireJSON(SPEC, "vecteurs", "ct-2", "evenements", "journal-demo", "pieces.json");
    const rep = tmp("noortrace-ct6-pieces-");
    for (const p of pieces) fs.writeFileSync(path.join(rep, p.sha256.slice(2)), Buffer.from(p.bytes, "utf8"));
    const ok = rapportJSON([dossier, "--pieces", rep]);
    // Code 3 : le dossier de démonstration de CT-2 est signé par une clé d'essai (CT-6 EX-6.26) ; rien n'échoue.
    expect([ok.code, ok.doc.failed_checks, ok.doc.incomplete_reasons]).to.deep.equal([3, [], ["piece_essai", "confiance_non_ancree"]]);
    expect(ok.doc.inputs.pieces).to.deep.equal({ path: rep, files: 7 });
    expect(ok.doc.checks.find((c) => c.id === "E-6").detail).to.equal("7 pièce(s) fournie(s) à part vérifiée(s)");
    const cible = J.analyserJSONStrict(fs.readFileSync(path.join(dossier, "evenement.json"))).execution.result.sha256.slice(2);
    fs.appendFileSync(path.join(rep, cible), "x");
    const ko = rapportJSON([dossier, "--pieces", rep]);
    expect(ko.code).to.equal(1);
    expect(ko.doc.failed_checks).to.deep.equal(["E-6"]);
    expect(ko.doc.checks.find((c) => c.id === "E-6").detail).to.match(new RegExp(`^evenement : execution\\.result : pièce ${cible} : sha256 de la pièce fournie différent du sha256 déclaré`));
    fs.rmSync(rep, { recursive: true, force: true });
  });

  it("--second-manifeste : la période suivante se chaîne (P-5 réussie) ; une période non contiguë fait échouer P-5", function () {
    const dossier = path.join(CT1, "dossiers", "valide-seq-7");
    const suivant = rapportJSON([dossier, "--second-manifeste", path.join(CT1, "manifestes", "periode-2.json")]);
    // Code 3 : clés d'essai de CT-1 (CT-6 EX-6.26) ; P-5 réussie, rien n'échoue.
    expect([suivant.code, suivant.doc.failed_checks]).to.deep.equal([3, []]);
    expect(suivant.doc.checks.find((c) => c.id === "P-5").detail).to.equal("periodHash 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 signé par rec-test-02 ; continuité avec le manifeste suivant (periodHash 0xe867be7f64b77e49a9c3066d33aa39cffc5b5a588edec54f99cb2d07ff33bf19) vérifiée");
    expect(suivant.doc.inputs.second_manifest.path).to.equal(path.join(CT1, "manifestes", "periode-2.json"));
    const discontinu = rapportJSON([dossier, "--second-manifeste", path.join(CT1, "manifestes", "periode-3.json")]);
    expect(discontinu.code).to.equal(1);
    expect(discontinu.doc.failed_checks).to.deep.equal(["P-5"]);
    const meme = rapportJSON([dossier, "--second-manifeste", path.join(CT1, "manifestes", "periode-1.json")]);
    expect(meme.doc.failed_checks).to.deep.equal(["P-5"]);
    expect(meme.doc.checks.find((c) => c.id === "P-5").detail).to.include("ni précédent ni suivant");
  });
});

// ---------------------------------------------------------------------------
describe("CT-6 : génération déterministe de spec/vecteurs/ct-6", function () {
  this.timeout(300_000);

  it("rejouer scripts/vecteurs/generer-ct6.mjs dans un répertoire vide redonne les mêmes octets que le dépôt (entrées exceptées)", function () {
    const sortie = tmp("noortrace-vecteurs-ct6-");
    const r = genererCt6({ racine: sortie });
    expect(r.dossiers.length).to.be.at.least(34);
    const lister = (racine) => {
      const out = [];
      const marcher = (d) => {
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
          const p = path.join(d, e.name);
          if (e.isDirectory()) marcher(p);
          else out.push(path.relative(racine, p).split(path.sep).join("/"));
        }
      };
      marcher(racine);
      return out.sort();
    };
    // Entrées que le générateur ne réécrit jamais (EX-A.1) : la capture et confrontation/, qu'il lit, et la capture
    // d'une chaîne post-quantique (complément du 2026-12-28), qu'il ne lit pas.
    const entree = (f) => f.startsWith("registre/capture/") || f.startsWith("registre/capture-post-quantique/") || f.startsWith("confrontation/");
    const produits = lister(sortie);
    expect(produits).to.deep.equal(lister(CT6).filter((f) => !entree(f)));
    for (const f of produits) expect(J.sha256(fs.readFileSync(path.join(sortie, f))), f).to.equal(J.sha256(fs.readFileSync(path.join(CT6, f))));
    fs.rmSync(sortie, { recursive: true, force: true });
  });

  it("le générateur n'efface que ses propres entrées : racine étrangère refusée sans rien effacer, --sortie sans répertoire refusée (code 2)", function () {
    const etrangere = tmp("noortrace-vecteurs-ct6-etrangere-");
    fs.writeFileSync(path.join(etrangere, "precieux.txt"), "à garder\n");
    expect(() => genererCt6({ racine: etrangere })).to.throw(/entrées que le générateur n'écrit pas \(precieux\.txt\)/);
    expect(fs.readdirSync(etrangere)).to.deep.equal(["precieux.txt"]);
    fs.rmSync(etrangere, { recursive: true, force: true });
    const r = spawnSync(process.execPath, [path.join(PROJECT_ROOT, "scripts", "vecteurs", "generer-ct6.mjs"), "--sortie"], { encoding: "utf8" });
    expect([r.status, r.stderr]).to.deep.equal([2, "generer-ct6 : --sortie attend un répertoire\n"]);
  });

  it("le vérificateur en mémoire (verifierRepertoire) et la ligne de commande donnent le même corps de rapport", function () {
    const corps = verifierRepertoire(COMPLET, { ancres: ANCRES_TEST, entetes: CHAINE });
    const { doc } = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    for (const cle of ["event", "org_id", "journal_id", "period", "controls", "checks", "failed_checks", "blocking_unexecuted", "absent_parts", "warnings", "facts", "verdict", "exit_code", "statement", "bound"]) expect(doc[cle], cle).to.deep.equal(corps[cle]);
  });
});

// ---------------------------------------------------------------------------
// Corrections de la revue de CT-6 : chaque règle corrigée a son test.
describe("CT-6 : règles précisées par la revue", function () {
  this.timeout(300_000);

  it("F3 selon approval.decision : refus signé, demande expirée sans signature ; facts.approval.decision (EX-6.8, EX-6.11)", function () {
    const refus = rapportJSON(argumentsDossier("valide-decision-refusee").args);
    // Code 3 depuis le complément du 2026-11-23 (CT-6 EX-6.26) : clés et approbateurs d'essai ; rien n'échoue.
    expect([refus.code, refus.doc.failed_checks]).to.deep.equal([3, []]);
    expect(refus.doc.statement.fr).to.include(` ; l'événement porte le refus de la demande 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signé par 0x70997970c51812dc3a010c7d01b50e0d17dc79c8${MENTION_FR} et 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc${MENTION_FR} (2 signatures, seuil de 2 sur 3 du jeu déclaré par le dossier) ; `);
    expect(refus.doc.statement.en).to.include(`; the event carries the refusal of request 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signed by 0x70997970c51812dc3a010c7d01b50e0d17dc79c8${MENTION_EN} and 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc${MENTION_EN} (2 signatures, threshold 2 of 3 of the set declared by the dossier); `);
    expect(refus.doc.statement.fr).to.not.include("approuvé");
    expect(refus.doc.facts.approval.decision).to.equal("refuse");
    expect(refus.doc.controls[6].summary).to.equal("apr-2201 (refus) : 2 signatures, seuil 2 sur 3");
    const expire = rapportJSON(argumentsDossier("valide-decision-expiree").args);
    expect([expire.code, expire.doc.failed_checks]).to.deep.equal([3, []]);
    expect(expire.doc.statement.fr).to.include(" ; l'événement porte une demande d'approbation expirée sans signature (seuil de 2 sur 3 du jeu déclaré par le dossier) ; ");
    expect(expire.doc.statement.en).to.include("; the event carries an approval request that expired without signature (threshold 2 of 3 of the set declared by the dossier); ");
    expect(expire.doc.facts.approval).to.deep.equal({ decision: "expire", ticket: "apr-2201", approvers: [], required: 2, size: 3, set_source: "dossier" });
    expect(expire.doc.controls[6].summary).to.equal("apr-2201 (demande expirée) : aucune signature, seuil 2 sur 3");
    const complet = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    expect(complet.doc.facts.approval.decision).to.equal("approuve");
  });

  it("F3 nomme la demande (request_hash) et le ticket que les approbateurs ont signés, non l'appel prouvé : énoncé du vérificateur et attendu.json de chaque dossier à approbation ou refus (EX-6.8, EX-6.11, §7.2 ; décision du porteur du 2026-11-16)", function () {
    const f3 = (ap) => {
      // Complément du 2026-11-23 (EX-6.8) : un approbateur d'essai est suivi de la mention.
      const liste = (et) => {
        const xs = ap.approvers.map((a) => (V.estApprobateurEssai(a) ? a + (et === "et" ? MENTION_FR : MENTION_EN) : a));
        return xs.length === 1 ? xs[0] : `${xs.slice(0, -1).join(", ")} ${et} ${xs.at(-1)}`;
      };
      const sig = ap.approvers.length === 1 ? "1 signature" : `${ap.approvers.length} signatures`;
      const { required, size } = ap.threshold;
      return ap.decision === "approuve"
        ? { fr: ` ; l'événement porte l'approbation de la demande ${ap.request_hash} (ticket ${ap.ticket}), signée par ${liste("et")} (${sig}, seuil de ${required} sur ${size} du jeu déclaré par le dossier)`, en: `; the event carries the approval of request ${ap.request_hash} (ticket ${ap.ticket}), signed by ${liste("and")} (${sig}, threshold ${required} of ${size} of the set declared by the dossier)` }
        : { fr: ` ; l'événement porte le refus de la demande ${ap.request_hash} (ticket ${ap.ticket}), signé par ${liste("et")} (${sig}, seuil de ${required} sur ${size} du jeu déclaré par le dossier)`, en: `; the event carries the refusal of request ${ap.request_hash} (ticket ${ap.ticket}), signed by ${liste("and")} (${sig}, threshold ${required} of ${size} of the set declared by the dossier)` };
    };
    // Le vérificateur de référence, sur un dossier à approbation et sur un dossier à refus.
    for (const nom of ["valide-seq-7-complet", "valide-decision-refusee"]) {
      const { args } = argumentsDossier(nom);
      const { doc } = rapportJSON(args);
      const ap = lireJSON(DOSSIERS, nom, "evenement.json").approval;
      expect(doc.controls[6].status, nom).to.equal("reussi");
      expect(doc.statement.fr, nom).to.include(f3(ap).fr + " ; ");
      expect(doc.statement.en, nom).to.include(f3(ap).en + "; ");
    }
    // Chaque attendu.json de ct-6 dont le contrôle 7 réussit sur une approbation ou un refus porte F3 sous cette forme, et jamais l'ancienne.
    let vus = 0;
    for (const nom of fs.readdirSync(DOSSIERS).sort()) {
      const a = lireJSON(DOSSIERS, nom, "attendu.json");
      for (const s of [a.statement?.fr ?? "", a.statement?.en ?? ""]) {
        expect(s, nom).to.not.match(/a été approuvé par|was approved by|porte un refus signé par|carries a refusal signed by/);
      }
      if (!a.statement || ![0, 3].includes(a.exit_code) || a.control_statuses?.["7"] !== "reussi") continue;
      let ev;
      try {
        ev = lireJSON(DOSSIERS, nom, "evenement.json");
      } catch {
        continue;
      }
      if (!["approuve", "refuse"].includes(ev?.approval?.decision)) continue;
      expect(a.statement.fr, nom).to.include(f3(ev.approval).fr);
      expect(a.statement.en, nom).to.include(f3(ev.approval).en);
      vus++;
    }
    expect(vus).to.be.at.least(47);
  });

  it("provenance clé par clé (révision 0.9 de CT-6, annexe A.7) : le fichier d'ancres ne porte pas rec-test-02, clé du manifeste : N-3 et le contrôle 6 sont non exécutés (ancre_absente, EX-12.4) ; rec-test-01 déclarée par le dossier, rec-test-02 inscrite au registre (R-10 réussie) : provenance mixte écrite clé par clé dans l'énoncé (EX-6.8) ; N-4 absente", function () {
    const { a, args } = argumentsDossier("valide-provenance-mixte");
    const { doc } = rapportJSON(args);
    const statut = (id) => doc.checks.find((c) => c.id === id);
    expect([statut("N-3").status, statut("N-3").reason]).to.deep.equal(["non_execute", "ancre_absente"]);
    expect([doc.controls[5].status, doc.controls[5].reason, doc.controls[5].summary]).to.deep.equal(["non_execute", "ancre_absente", null]);
    expect(statut("R-10").status).to.equal("reussi");
    expect(doc.checks.map((c) => c.id)).to.not.include("N-4");
    expect(doc.statement.fr).to.include("l'événement est signé par la clé d'enregistreur rec-test-01 et le manifeste par la clé rec-test-02, clé rec-test-01 déclarée par le dossier, clé rec-test-02 inscrite au registre ; ");
    expect(doc.statement.fr).to.not.include("clés inscrites au registre");
    expect(doc.statement).to.deep.equal(a.statement);
  });

  it("P-1 en échec avec les cinq parties : seules T-2, O-2, R-9 et R-10 sont non exécutées sans raison admise (EX-5.4) ; contrôle 5 non réussi sans O-2 (EX-10.12)", function () {
    const { code, doc } = rapportJSON(argumentsDossier("invalide-p1-manifeste-membre-en-trop").args);
    expect(code).to.equal(1);
    expect(doc.failed_checks).to.deep.equal(["P-1", "P-5"]);
    expect(doc.blocking_unexecuted).to.deep.equal(["T-2", "O-2", "R-9", "R-10"]);
    expect([doc.controls[4].status, doc.controls[4].reason]).to.deep.equal(["non_execute", "prerequis_en_echec"]);
    expect(doc.facts.bitcoin).to.equal(null);
    expect(doc.checks.filter((c) => /^[OR]-/.test(c.id) && !["O-2", "R-9", "R-10"].includes(c.id)).every((c) => c.status === "reussi" || (c.id === "R-3" && c.status === "reussi"))).to.equal(true);
  });

  it("AV-K-4 : jeton du point postérieur de plus de 3600 s à checkpoint_ts, avertissement sans effet sur le verdict (CT-6 §7.9, CT-5 §13)", async function () {
    const G = await import("../scripts/vecteurs/ct6/rfc3161.mjs");
    const crypto = await import("node:crypto");
    const materiel = G.materielTest(G.chargerCles(path.join(CT6, "rfc3161", "cles")));
    const rep = path.join(DOSSIERS, "valide-point-de-controle-point-contresigne");
    const lireDossier = () => Object.fromEntries(fs.readdirSync(rep).filter((f) => V.FICHIERS_DOSSIER.includes(f)).map((f) => [f, fs.readFileSync(path.join(rep, f))]));
    const ancres = V.controlerAncres(fs.readFileSync(ANCRES_TEST), SCHEMAS);
    const avant = V.verifierDossierComplet({ fichiers: lireDossier(), schemas: SCHEMAS, ancres });
    // Les avertissements de pièce d'essai (CT-6 EX-6.24, complément du 2026-11-19) sont laissés de côté ; ils rendent le
    // code 3 depuis le complément du 2026-11-23 (EX-6.26), sans qu'aucune vérification échoue.
    const horsEssai = (ws) => ws.map((w) => w.id).filter((id) => !["AV-T-5", "AV-R-4", "AV-N-1", "AV-N-2"].includes(id));
    expect([avant.exit_code, avant.failed_checks, horsEssai(avant.warnings)]).to.deep.equal([3, [], []]);
    expect(V.SEUIL_AV_K4_S).to.equal(3600);
    const fichiers = lireDossier();
    const partie = J.analyserJSONStrict(fichiers["points-de-controle.json"]);
    const jeton = (genTime) => G.construireJeton({ empreinte: Buffer.from(partie.checkpoint_hash.slice(2), "hex"), genTime, serie: 4242, nonce: BigInt("0x" + crypto.createHash("sha256").update("noortrace/test/av-k-4", "utf8").digest().subarray(0, 8).toString("hex")), tsaNom: materiel.nomTsa, certificats: [materiel.certs["tsa-test"]], signataire: materiel.certs["tsa-test"], cle: materiel.cles["tsa-test"] });
    const verifier = (genTime) => {
      const p = { ...partie, anchors: { ...partie.anchors, rfc3161: { token: Buffer.from(jeton(genTime)).toString("base64") } } };
      const { fichiers: f } = J.reindexerDossier({ ...fichiers, "points-de-controle.json": Buffer.from(JSON.stringify(p, null, 2) + "\n") });
      return V.verifierDossierComplet({ fichiers: f, schemas: SCHEMAS, ancres });
    };
    // 09:35:00.000Z + 3599 s + 1 s de précision : borne à 3600 s exactement, pas d'avertissement.
    const limite = verifier("20261105103459Z");
    expect([limite.exit_code, limite.failed_checks, horsEssai(limite.warnings)]).to.deep.equal([3, [], []]);
    const tardif = verifier("20261105113500Z");
    expect(tardif.exit_code).to.equal(3);
    expect(tardif.failed_checks).to.deep.equal([]);
    const w = tardif.warnings.find((x) => x.id === "AV-K-4");
    expect(w, "AV-K-4").to.not.equal(undefined);
    expect(w.check).to.equal("K-7");
  });

  it("ordre des avertissements : vérification qui les lève dans l'ordre du rapport, puis identifiant, puis émission (EX-6.15)", function () {
    const liste = [{ id: "T-1" }, { id: "T-9" }, { id: "O-4" }, { id: "O-5" }, { id: "O-7" }, { id: "R-5" }, { id: "R-10" }];
    const a = [{ id: "AV-R-1", check: "R-10" }, { id: "AV-O-3", check: "O-5" }, { id: "AV-O-2", check: "O-7", n: 1 }, { id: "AV-O-1", check: "O-4" }, { id: "AV-O-2", check: "O-7", n: 2 }, { id: "AV-T-4", check: "T-9" }, { id: "AV-T-2", check: "T-9" }];
    expect(V.ordonnerAvertissements(a, liste).map((w) => `${w.id}${w.n ?? ""}`)).to.deep.equal(["AV-T-2", "AV-T-4", "AV-O-1", "AV-O-3", "AV-O-21", "AV-O-22", "AV-R-1"]);
    expect(lireJSON(DOSSIERS, "valide-deux-attestations", "attendu.json").warnings.filter((id) => /^AV-O-/.test(id))).to.deep.equal(["AV-O-1", "AV-O-3"]);
    // À vérification égale, familles dans l'ordre T, O, R, N, K, AT (complément du 2026-11-19 d'EX-6.15).
    expect(V.ordonnerAvertissements([{ id: "AV-K-2", check: "K-7" }, { id: "AV-T-5", check: "K-7" }], [{ id: "K-7" }]).map((w) => w.id)).to.deep.equal(["AV-T-5", "AV-K-2"]);
  });

  it("--version et --aide exclusives : avec un répertoire ou une autre option, code 2 (usage), en JSON avec --json (EX-8.2)", function () {
    expect(lancer(["--version"]).code).to.equal(0);
    expect(lancer(["--aide", "--langue", "en"]).code).to.equal(0);
    const r = lancer(["--version", "--json"]);
    expect(r.code).to.equal(2);
    const doc = JSON.parse(r.stdout);
    expect([doc.exit_code, doc.error.kind]).to.deep.equal([2, "usage"]);
    expect(J.validerSchema(doc, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS })).to.deep.equal([]);
    expect(lancer([COMPLET, "--version"]).code).to.equal(2);
    expect(lancer(["--aide", "--version"]).code).to.equal(2);
    expect(lancer(["--help", "--detail"]).code).to.equal(2);
  });

  it("verifier.schemas : les dix schémas embarqués (point-de-controle depuis la révision 0.2, attestation-perimetre depuis la révision 0.3, EX-8.11), dans l'ordre fixé, quelles que soient les options (section 8.6)", function () {
    const ordre = ["evenement", "manifeste", "dossier", "point-de-controle", "attestation-perimetre", "registre", "validateurs", "ancres-confiance", "entetes-bitcoin", "rapport-verification"].map((n) => `https://noortrace.example/schemas/v0/${n}.schema.json`);
    for (const args of [[COMPLET], [COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]]) expect(rapportJSON(args).doc.verifier.schemas.map((s) => s.id)).to.deep.equal(ordre);
  });

  it("période aux bornes extrêmes admises par le schéma : même code en lecture et en JSON, aucune RangeError (EX-8.4, EX-15.2)", function () {
    const rep = tmp("noortrace-ct6-periode-extreme-");
    try {
      for (const f of fs.readdirSync(COMPLET)) if (V.FICHIERS_DOSSIER.includes(f)) fs.copyFileSync(path.join(COMPLET, f), path.join(rep, f));
      const m = lireJSON(rep, "manifeste.json");
      fs.writeFileSync(path.join(rep, "manifeste.json"), JSON.stringify({ ...m, period_start: 9007199254735200, period_end: 9007199254738800 }, null, 2) + "\n");
      const fichiers = Object.fromEntries(fs.readdirSync(rep).map((f) => [f, fs.readFileSync(path.join(rep, f))]));
      for (const [f, contenu] of Object.entries(J.reindexerDossier(fichiers).fichiers)) fs.writeFileSync(path.join(rep, f), contenu);
      const json = rapportJSON([rep]);
      const lisible = lancer([rep]);
      const anglais = lancer([rep, "--langue", "en"]);
      expect([json.code, lisible.code, anglais.code], lisible.stderr).to.deep.equal([1, 1, 1]);
      expect(lisible.stdout).to.match(/^Période {7}: 285428751-11-12T06:00:00Z à 285428751-11-12T07:00:00Z, periodHash 0x[0-9a-f]{64}$/m);
    } finally {
      fs.rmSync(rep, { recursive: true, force: true });
    }
  });

  it("compatibilité CT-1 : un fichier d'ancres qui donne une autre clé pour l'organisation et le journal fait échouer N-3 (EX-6.14)", function () {
    const r = rapportJSON([path.join(CT1, "dossiers", "valide-seq-7"), "--ancres", path.join(CT6, "ancres", "ancres-cle-enregistreur-autre.json")]);
    expect([r.code, r.doc.failed_checks]).to.deep.equal([1, ["N-3"]]);
  });
});

// ---------------------------------------------------------------------------
// Révision 0.3 de CT-6 : la partie attestation-perimetre.json (CT-1 révision
// 0.4, CT-7 section 7), vérifications AT-1 à AT-7 rangées sous les contrôles 7
// et 6, sans effet sur les statuts ni sur le verdict (section 5.5, V-10).
describe("CT-6 révision 0.3 : attestation de périmètre (section 5.5, EX-6.19 à EX-6.21, V-10)", function () {
  this.timeout(300_000);
  const FICHIER = J.PARTIE_ATTESTATION_PERIMETRE.file;
  const lireDossier = (rep) => Object.fromEntries(fs.readdirSync(rep).filter((f) => V.FICHIERS_DOSSIER.includes(f)).map((f) => [f, fs.readFileSync(path.join(rep, f))]));
  /** Les dossiers qui portent la partie, dans ct-1 et ct-6, avec leurs ancres et en-têtes. */
  const porteurs = () => {
    const out = [];
    for (const n of fs.readdirSync(path.join(CT1, "dossiers")).sort()) if (fs.existsSync(path.join(CT1, "dossiers", n, FICHIER))) out.push({ nom: `ct-1/${n}`, rep: path.join(CT1, "dossiers", n), ancres: null, entetes: null });
    for (const n of fs.readdirSync(DOSSIERS).sort()) {
      if (!fs.existsSync(path.join(DOSSIERS, n, FICHIER))) continue;
      const a = lireJSON(DOSSIERS, n, "attendu.json");
      out.push({ nom: `ct-6/${n}`, rep: path.join(DOSSIERS, n), ancres: a.anchors ? path.resolve(DOSSIERS, n, a.anchors) : null, entetes: a.bitcoin_headers ? path.resolve(DOSSIERS, n, a.bitcoin_headers) : null });
    }
    return out;
  };
  const verifier = (fichiers, { ancres, entetes }) => V.verifierDossierComplet({ fichiers, schemas: SCHEMAS, ancres: ancres ? V.controlerAncres(fs.readFileSync(ancres), SCHEMAS) : null, entetes: entetes ? V.controlerEntetes(fs.readFileSync(entetes), SCHEMAS) : null });

  it("V-10 : chaque dossier qui porte la partie a le code, le verdict, failed_checks (hors D-2), blocking_unexecuted, les statuts des huit contrôles et la borne du même dossier privé de la partie (EX-A.20)", function () {
    const liste = porteurs();
    // Révision 0.5 de CT-1 : valide-at1-inscription-date-inexistante s'ajoute aux dix-neuf porteurs de CT-1.
    expect(liste.length).to.equal(20 + 5);
    for (const d of liste) {
      const avec = lireDossier(d.rep);
      const sans = { ...avec };
      delete sans[FICHIER];
      const reindexe = J.reindexerDossier(sans).fichiers;
      const nbParts = J.analyserJSONStrict(reindexe["dossier.json"]).parts.length;
      expect([12, 13], d.nom).to.include(nbParts);
      const r1 = verifier(avec, d);
      const r2 = verifier(Object.fromEntries(Object.entries(reindexe).map(([f, c]) => [f, Buffer.isBuffer(c) ? c : Buffer.from(c)])), d);
      const sansD2 = (l) => l.filter((id) => id !== "D-2");
      expect(r2.checks.some((c) => c.id.startsWith("AT-")), d.nom).to.equal(false);
      expect(r2.facts.perimeter, d.nom).to.equal(null);
      expect(r1.checks.some((c) => c.id.startsWith("AT-")), d.nom).to.equal(true);
      expect(sansD2(r1.failed_checks), d.nom).to.deep.equal(sansD2(r2.failed_checks));
      expect(r1.blocking_unexecuted, d.nom).to.deep.equal(r2.blocking_unexecuted);
      expect(r1.controls.map((c) => [c.number, c.status, c.reason, c.summary]), d.nom).to.deep.equal(r2.controls.map((c) => [c.number, c.status, c.reason, c.summary]));
      expect(r1.bound, d.nom).to.equal(r2.bound);
      if (!r1.failed_checks.includes("D-2")) expect([r1.verdict, r1.exit_code], d.nom).to.deep.equal([r2.verdict, r2.exit_code]);
      // Les AT- figurent après les K- (ou A-4) et avant T-1 ; le contrôle 7 liste AT-1 à AT-5, le 6 AT-6 et AT-7.
      const ids = r1.checks.map((c) => c.id);
      const i1 = ids.indexOf("AT-1");
      expect(ids.slice(i1, i1 + 7), d.nom).to.deep.equal(["AT-1", "AT-2", "AT-3", "AT-4", "AT-5", "AT-6", "AT-7"]);
      expect(ids[i1 - 1], d.nom).to.match(/^(A-4|K-9)$/);
      if (ids.includes("T-1")) expect(ids.indexOf("T-1"), d.nom).to.equal(i1 + 7);
      expect(r1.controls[6].checks.filter((id) => id.startsWith("AT-")), d.nom).to.deep.equal(["AT-1", "AT-2", "AT-3", "AT-4", "AT-5"]);
      expect(r1.controls[5].checks.filter((id) => id.startsWith("AT-")), d.nom).to.deep.equal(["AT-6", "AT-7"]);
      // Énoncé : même énoncé que sans la partie, FP inséré avant F7 ou F8 (EX-6.19) ; pas de FP dans un énoncé invalide.
      if (r1.failed_checks.includes("D-2")) expect(r1.verdict, d.nom).to.equal("invalide");
      else if (r1.verdict === "invalide") expect(r1.statement, d.nom).to.deep.equal(r2.statement);
      else {
        const fp = V.fragmentPerimetre({ retenue: r1.facts.perimeter !== null, faits: r1.facts.perimeter, checks: r1.checks.filter((c) => c.id.startsWith("AT-")), nonRetenue: r1.checks.filter((c) => c.id.startsWith("AT-") && c.status === "echoue").map((c) => c.id) }, r1.facts.recorder_keys?.event_key_source ?? "dossier", essaiDe(r1));
        for (const l of ["fr", "en"]) {
          const sansFp = r1.statement[l].replace(fp[l], "");
          expect(sansFp, `${d.nom} ${l}`).to.equal(r2.statement[l]);
          expect(r1.statement[l].length, `${d.nom} ${l}`).to.equal(r2.statement[l].length + fp[l].length);
        }
      }
    }
  });

  it("EX-7.3 de CT-6, EX-7.18 point 3 de CT-7 : aucun texte des rapports n'applique « prouvé », « vérifié » ou « conforme » au périmètre ; le seul verbe est « déclaré »", function () {
    const fautes = [];
    const examiner = (nom, texte) => {
      for (const segment of String(texte).split(/ ; |; |\n/)) {
        if (/périmètre/i.test(segment)) {
          // « l'événement prouvé » désigne l'événement du dossier (clause d'inscription d'EX-6.19), non le périmètre.
          if (/prouvé/.test(segment.replace(/non prouvé/g, "").replace(/l'événement prouvé/g, ""))) fautes.push(`${nom} : ${segment}`);
          if (/vérifié|conforme/.test(segment)) fautes.push(`${nom} : ${segment}`);
        }
        if (/perimeter/i.test(segment)) {
          if (/proven/.test(segment.replace(/not proven/g, "").replace(/proven event/g, ""))) fautes.push(`${nom} : ${segment}`);
          if (/verified|compliant/.test(segment)) fautes.push(`${nom} : ${segment}`);
        }
      }
    };
    for (const d of porteurs()) {
      for (const langue of ["fr", "en"]) {
        const args = [d.rep, ...(d.ancres ? ["--ancres", d.ancres] : []), ...(d.entetes ? ["--entetes-bitcoin", d.entetes] : []), "--langue", langue];
        const { doc } = rapportJSON(args);
        examiner(d.nom, doc.statement.fr);
        examiner(d.nom, doc.statement.en);
        for (const c of doc.checks) examiner(`${d.nom} ${c.id}`, c.detail ?? "");
        for (const w of doc.warnings) examiner(`${d.nom} ${w.id}`, w.detail);
        for (const c of doc.controls) examiner(`${d.nom} contrôle ${c.number}`, c.summary ?? "");
        examiner(d.nom, lancer([...args, "--detail"]).stdout);
      }
    }
    expect(fautes).to.deep.equal([]);
  });

  it("facts.perimeter (EX-6.20) : l'exemple annoté faits_perimetre de CT-6 est conforme et égal au fait du dossier valide-seq-12-attestation-inscrite ; null sans la partie ou quand l'attestation n'est pas retenue", function () {
    const md = fs.readFileSync(path.join(SPEC, "CT-6-verificateur.md"), "utf8");
    const exemple = J.analyserJSONStrict(/<!-- schema: faits_perimetre -->\n```json\n([\s\S]*?)\n```/.exec(md)[1]);
    expect(J.validerSchema(exemple, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS, fragment: "#/$defs/faits_perimetre" })).to.deep.equal([]);
    const { doc } = rapportJSON([path.join(CT1, "dossiers", "valide-seq-12-attestation-inscrite")]);
    expect(doc.facts.perimeter).to.deep.equal(exemple);
    expect(rapportJSON([path.join(CT1, "dossiers", "valide-seq-7")]).doc.facts.perimeter).to.equal(null);
    expect(rapportJSON([path.join(CT1, "dossiers", "valide-at3-signature-substituee")]).doc.facts.perimeter).to.equal(null);
    // Rapport invalide : facts.perimeter gardé pour le diagnostic (EX-6.13, EX-6.20), FP absent de l'énoncé.
    const t6 = argumentsDossier("invalide-t6-signature-attestation");
    const inv = rapportJSON(t6.args).doc;
    expect(inv.verdict).to.equal("invalide");
    expect(inv.facts.perimeter.provenance).to.equal("declaree");
    expect(inv.statement.fr).to.not.match(/périmètre/);
  });

  it("FP de l'exemple d'EX-6.19 (français et anglais) et ligne lisible « Périmètre » (EX-8.10) ; AT- en échec « (sans effet sur le verdict) »", function () {
    const md = fs.readFileSync(path.join(SPEC, "CT-6-verificateur.md"), "utf8");
    const blocs = md.split("**EX-6.19 (fragment FP")[1].split("**EX-6.9**")[0].match(/```text\n([\s\S]*?)\n```/g).map((b) => b.replace(/^```text\n/, "").replace(/\n```$/, ""));
    const { doc } = rapportJSON([path.join(CT1, "dossiers", "valide-seq-12-attestation-inscrite")]);
    expect(doc.statement.fr).to.include(blocs[0]);
    expect(doc.statement.en).to.include(blocs[1]);
    expect(doc.statement.fr.endsWith(`${blocs[0]} ; ce dossier ne prouve rien sur sa date (contrôles 4 et 5), sur une approbation (contrôle 7) ni sur son inscription au registre (contrôle 8).`)).to.equal(true);
    const fr = lancer([path.join(CT1, "dossiers", "valide-seq-12-attestation-inscrite")]).stdout.split("\n");
    expect(fr).to.include("Périmètre     : déclaré, non prouvé : attestation 0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd, du 2026-11-01T00:00:00Z au 2027-01-31T23:59:59.999Z, 2 signatures, seuil de 2 sur 3 ; inscrite au seq 12");
    const en = lancer([path.join(CT1, "dossiers", "valide-seq-12-attestation-inscrite"), "--langue", "en"]).stdout.split("\n");
    expect(en).to.include("Perimeter     : declared, not proven: attestation 0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd, from 2026-11-01T00:00:00Z to 2027-01-31T23:59:59.999Z, 2 signatures, threshold 2 of 3; recorded at seq 12");
    const sub = lancer([path.join(CT1, "dossiers", "valide-at3-signature-substituee")]);
    // Code 3 : clés d'essai de CT-1 (EX-6.26) ; AT-3 en échec reste sans effet sur le verdict (jamais 1).
    expect(sub.code).to.equal(3);
    const ls = sub.stdout.split("\n");
    expect(ls).to.include("Périmètre     : attestation non retenue (AT-3 en échec)");
    expect(ls).to.include("  [ÉCHEC] (sans effet sur le verdict) AT-3 [7] signatures de l'attestation");
    expect(ls).to.include("  AV-AT-1 (AT-3) attestation de périmètre non retenue : AT-3 en échec ; elle ne change ni les statuts ni le verdict");
    // Pas de ligne « Périmètre » sans la partie déclarée présente.
    expect(lancer([path.join(CT1, "dossiers", "valide-seq-7-attestation-declaree-absente")]).stdout).to.not.match(/^Périmètre/m);
  });

  it("partie de 4 Mio plus un octet : non lue au-delà de la limite (EX-4.13, EX-4.15), SHA-256 calculé en flux pour D-2 ; AT-1 échoue et rien d'autre : code 3 (pièces d'essai), jamais 1", function () {
    const { code, doc } = rapportJSON([path.join(CT1, "dossiers", "valide-at1-taille")]);
    // Code 3, non 1 : AT-1 est sans effet sur le verdict ; 3 et non 0 parce que le dossier de CT-1 est signé par une
    // clé d'essai (complément du 2026-11-23, EX-6.26).
    expect([code, doc.verdict, doc.incomplete_reasons]).to.deep.equal([3, "incomplet", ["piece_essai", "confiance_non_ancree"]]);
    expect(doc.failed_checks).to.deep.equal([]);
    const at1 = doc.checks.find((c) => c.id === "AT-1");
    expect(at1.status).to.equal("echoue");
    expect(at1.detail).to.match(/4194305 octets, au-delà de la limite de 4194304 octets/);
    // Le même fichier dont l'index déclare un autre SHA-256 : D-2 échoue, invalide.
    const rep = tmp("noortrace-ct6-attestation-grande-");
    try {
      for (const f of fs.readdirSync(path.join(CT1, "dossiers", "valide-at1-taille"))) if (V.FICHIERS_DOSSIER.includes(f)) fs.copyFileSync(path.join(CT1, "dossiers", "valide-at1-taille", f), path.join(rep, f));
      const idx = lireJSON(rep, "dossier.json");
      idx.parts[13].sha256 = "0x" + "00".repeat(32);
      fs.writeFileSync(path.join(rep, "dossier.json"), JSON.stringify(idx, null, 2) + "\n");
      const r = rapportJSON([rep]);
      expect([r.code, r.doc.failed_checks]).to.deep.equal([1, ["D-2"]]);
    } finally {
      fs.rmSync(rep, { recursive: true, force: true });
    }
  });

  it("--exiger ne nomme que les huit contrôles : une attestation non retenue ne rend pas un dossier incomplet ; le rapport de la révision 0.2 d'un dossier sans la partie ne diffère que par verifier.schemas et facts.perimeter (EX-6.21)", function () {
    const r = lancer([path.join(CT1, "dossiers", "valide-at3-signature-substituee"), "--exiger", "1,2,3,6,7"]);
    // Complément du 2026-11-19 (CT-6 EX-6.25) : code 3, mais seulement parce que les contrôles 6 et 7 reposent sur les clés et
    // les approbateurs d'essai de CT-1 §13 ; l'attestation non retenue n'y est pour rien (contrôles 6 et 7 réussis).
    expect(r.code).to.equal(3);
    expect(r.stdout).to.include("INCOMPLET — contrôle(s) exigé(s) sans valeur de preuve (pièce d'essai) : 6, 7 ; repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5) ; confiance non ancrée par le réviseur : clé d'enregistreur prise dans le dossier, non dans les ancres\n");
    // Exigence remplie (1, 2, 3), mais pièces d'essai : code 3 pour elles (EX-6.26) et, le dossier étant vérifié sans
    // ancres, pour la confiance non ancrée (complément du 2026-12-27).
    const trois = rapportJSON([path.join(CT1, "dossiers", "valide-at3-signature-substituee"), "--exiger", "1,2,3"]);
    expect([trois.code, trois.doc.incomplete_reasons]).to.deep.equal([3, ["piece_essai", "confiance_non_ancree"]]);
    // Les rapports des dossiers antérieurs portent facts.perimeter à null, en dernière clé de facts.
    for (const n of ["valide-seq-7-complet", "valide-point-de-controle-complet", "invalide-t6-signature"]) {
      const { doc } = rapportJSON(argumentsDossier(n).args);
      expect(Object.keys(doc.facts), n).to.deep.equal(["recorder_keys", "approval", "timestamp", "bitcoin", "registry", "checkpoint", "perimeter"]);
      expect(doc.facts.perimeter, n).to.equal(null);
      expect(doc.checks.some((c) => c.id.startsWith("AT-")), n).to.equal(false);
    }
  });
});

describe("CT-6 complément du 2026-11-19 : pièces d'essai (section 6.10, EX-6.23 à EX-6.25)", function () {
  this.timeout(120000);
  const CT6_MD = fs.readFileSync(path.join(PROJECT_ROOT, "spec", "CT-6-verificateur.md"), "utf8");
  const GO_ESSAI = fs.readFileSync(path.join(PROJECT_ROOT, "verificateur", "commun", "essai.go"), "utf8");
  /** Valeurs hexadécimales du passage de 6.10 compris entre deux repères. */
  const valeursTexte = (debut, fin) => {
    const i = CT6_MD.indexOf(debut);
    const j = CT6_MD.indexOf(fin, i);
    expect(i, debut).to.be.greaterThan(0);
    return [...CT6_MD.slice(i, j).matchAll(/0x[0-9a-f]{40,64}\b/g)].map((m) => m[0]).sort();
  };
  /** Valeurs d'une variable `var nom = ensemble(…)` du binaire Go. */
  const valeursGo = (nom) => {
    const m = new RegExp(`var ${nom} = ensemble\\(([^)]*)\\)`).exec(GO_ESSAI);
    expect(m, nom).to.not.equal(null);
    return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]).sort();
  };

  it("les valeurs d'EX-6.23 sont, mot pour mot, celles de la référence et du binaire Go", async function () {
    const PE = V;
    const certificats = valeursTexte("Certificats d'essai (SHA-256 du DER", "Clés d'enregistreur : `rec-test-01`");
    const enregistreurs = valeursTexte("Clés d'enregistreur : `rec-test-01`", "Clés de chaîne :");
    const chaines = valeursTexte("Clés de chaîne :", "Approbateurs (comptes 0 à 19)");
    const approbateurs = valeursTexte("Approbateurs (comptes 0 à 19)", "Sortes pour lesquelles les données");
    expect([certificats.length, enregistreurs.length, chaines.length, approbateurs.length]).to.deep.equal([17, 3, 3, 20]);
    expect([...PE.CERTIFICATS_ESSAI].sort()).to.deep.equal(certificats);
    expect([...PE.CLES_ENREGISTREUR_ESSAI].sort()).to.deep.equal(enregistreurs);
    expect([...PE.CLES_CHAINE_ESSAI].sort()).to.deep.equal(chaines);
    expect([...PE.APPROBATEURS_ESSAI].sort()).to.deep.equal(approbateurs);
    expect([...PE.CHAINES_ESSAI]).to.deep.equal(["noortrace-2124-dev"]);
    expect([valeursGo("certificatsEssai"), valeursGo("clesEnregistreurEssai"), valeursGo("clesChaineEssai"), valeursGo("approbateursEssai"), valeursGo("chainesEssai")]).to.deep.equal([certificats, enregistreurs, chaines, approbateurs, ["noortrace-2124-dev"]]);
  });

  it("chaque certificat publié sous spec/vecteurs/ct-6/rfc3161/cles est un certificat d'essai d'EX-6.23", async function () {
    const PE = V;
    const crypto = await import("node:crypto");
    const dir = path.join(CT6, "rfc3161", "cles");
    const certs = fs.readdirSync(dir).filter((f) => f.endsWith(".pem") && !f.endsWith(".cle.pem"));
    expect(certs).to.have.length(16);
    for (const f of certs) {
      const der = Buffer.from(fs.readFileSync(path.join(dir, f), "utf8").replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
      expect(PE.estCertificatEssai("0x" + crypto.createHash("sha256").update(der).digest("hex")), f).to.equal(true);
    }
    // Aucune reconnaissance par le nom : un autre identifiant de chaîne, même « -test », n'est pas une pièce d'essai.
    expect([PE.estChaineEssai("noortrace-9999-test"), PE.estChaineEssai("NOORTRACE-2124-DEV")]).to.deep.equal([false, false]);
  });

  it("EX-6.25 : contrôles réussis sans valeur de preuve, d'après le seul rapport", async function () {
    const PE = V;
    const controls = [1, 2, 3, 4, 5, 6, 7, 8].map((number) => ({ number, status: "reussi" }));
    const w = (id, check) => ({ id, check });
    const essai = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
    const reel = "0x00000000000000000000000000000000000000aa";
    const cas = [
      [[], null, []],
      [[w("AV-N-1", "E-8"), w("AV-N-2", "E-9"), w("AV-T-5", "T-7"), w("AV-O-3", "O-5"), w("AV-R-4", "R-4")], { approvers: [essai], required: 1 }, [4, 5, 6, 7, 8]],
      [[w("AV-N-1", "P-5")], null, [6]],
      [[w("AV-N-1", "N-4")], null, [8]],
      [[w("AV-T-5", "K-7"), w("AV-O-3", "K-9"), w("AV-N-1", "K-3")], null, []],
      [[w("AV-N-2", "E-9")], { approvers: [reel, "0x00000000000000000000000000000000000000bb", essai], required: 2 }, []],
      [[w("AV-N-2", "E-9")], { approvers: [reel, essai], required: 2 }, [7]],
    ];
    for (const [warnings, approval, attendu] of cas) expect(PE.controlesSansValeur({ controls, warnings, facts: { approval } }), JSON.stringify(warnings)).to.deep.equal(attendu);
    const nonReussis = controls.map((c) => ({ ...c, status: "non_execute" }));
    expect(PE.controlesSansValeur({ controls: nonReussis, warnings: [w("AV-T-5", "T-7"), w("AV-O-3", "O-5")], facts: { approval: null } })).to.deep.equal([]);
  });

  it("--exiger : un contrôle exigé fait avec des pièces d'essai rend le code 3, nommé à part sur la ligne « Résultat » (EX-6.25, EX-8.6)", function () {
    const base = [COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE];
    const sans = rapportJSON(base);
    // Complément du 2026-11-23 (EX-6.26) : sans exigence, le dossier complet, fait de pièces d'essai, rend déjà 3.
    expect([sans.code, sans.doc.verdict, sans.doc.incomplete_reasons]).to.deep.equal([3, "incomplet", ["piece_essai"]]);
    expect(sans.doc.warnings.map((x) => [x.id, x.check])).to.deep.equal([["AV-N-1", "E-8"], ["AV-N-2", "E-9"], ["AV-N-2", "E-9"], ["AV-N-1", "P-5"], ["AV-T-5", "T-7"], ["AV-O-3", "O-5"], ["AV-R-4", "R-4"], ["AV-N-1", "N-4"]]);
    const pieces = "AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-O-3 (O-5), AV-R-4 (R-4), AV-N-1 (N-4)";
    expect(lancer(base).stdout).to.include(`\nRésultat      : INCOMPLET — repose sur des pièces d'essai : ${pieces}\n`);
    // Exigence remplie sans pièce d'essai (contrôles 1, 2, 3) : le code reste 3, pour les pièces seules.
    const trois = rapportJSON([...base, "--exiger", "1,2,3"]);
    expect([trois.code, trois.doc.incomplete_reasons]).to.deep.equal([3, ["piece_essai"]]);
    const exige = rapportJSON([...base, "--exiger", "4,5"]);
    expect([exige.code, exige.doc.verdict, exige.doc.controls.every((c) => c.status === "reussi"), exige.doc.statement, exige.doc.incomplete_reasons]).to.deep.equal([3, "incomplet", true, sans.doc.statement, ["exigence_non_remplie", "piece_essai"]]);
    expect(lancer([...base, "--exiger", "4,5"]).stdout).to.include(`\nRésultat      : INCOMPLET — contrôle(s) exigé(s) sans valeur de preuve (pièce d'essai) : 4, 5 ; repose sur des pièces d'essai : ${pieces}\n`);
    expect(lancer([...base, "--exiger", "5,8", "--langue", "en"]).stdout).to.include(`\nResult        : INCOMPLETE — required control(s) without evidential value (test piece): 5, 8; rests on test pieces: ${pieces}\n`);
    // Sans en-têtes, le contrôle 5 n'est pas fait : il est nommé parmi les non réussis, le 4 parmi les sans valeur.
    expect(lancer([COMPLET, "--ancres", ANCRES_TEST, "--exiger", "4,5"]).stdout).to.include("\nRésultat      : INCOMPLET — contrôle(s) exigé(s) non réussi(s) : 5 ; contrôle(s) exigé(s) sans valeur de preuve (pièce d'essai) : 4 ; repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-R-4 (R-4), AV-N-1 (N-4)\n");
  });
});

// ---------------------------------------------------------------------------
describe("CT-6 complément du 2026-11-23 : dossiers d'essai (EX-6.26, EX-8.12, EX-A.11)", function () {
  this.timeout(600000);
  const BIN = process.env.NOORTRACE_VERIFIER_BIN && fs.existsSync(process.env.NOORTRACE_VERIFIER_BIN) ? process.env.NOORTRACE_VERIFIER_BIN : null;
  const enAttenteSansBinaire = (ctx) => {
    (ctx.currentTest ?? ctx.test).title += " — en attente : binaire Go de CT-6 absent (NOORTRACE_VERIFIER_BIN) ; vérificateur JavaScript jugé";
    ctx.skip();
  };
  /** Rapport JSON et code des deux implémentations ; `go` nul sans binaire. */
  const deux = (args) => {
    const js = rapportJSON(args);
    let go = null;
    if (BIN) {
      const r = spawnSync(BIN, [...args, "--json"], { encoding: "utf8", cwd: PROJECT_ROOT, maxBuffer: 64 * 1024 * 1024 });
      const doc = JSON.parse(r.stdout);
      expect(J.validerSchema(doc, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS }), "binaire Go : rapport non conforme").to.deep.equal([]);
      expect(doc.exit_code, "binaire Go : exit_code").to.equal(r.status);
      go = { code: r.status, doc, lisible: spawnSync(BIN, args, { encoding: "utf8", cwd: PROJECT_ROOT, maxBuffer: 64 * 1024 * 1024 }).stdout };
    }
    return { js: { ...js, lisible: lancer(args).stdout }, go };
  };
  const ESSAI = ["AV-O-3", "AV-T-5", "AV-R-4", "AV-N-1", "AV-N-2"];

  it("EX-6.26 : valide-seq-7-complet sans --exiger rend le code 3, verdict incomplet, incomplete_reasons [piece_essai], aucune vérification en échec, dans les deux implémentations ; la ligne « Résultat » nomme chaque avertissement d'essai avec sa vérification (EX-8.6, point 11)", function () {
    const args = [COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE];
    const { js, go } = deux(args);
    const pieces = "AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-O-3 (O-5), AV-R-4 (R-4), AV-N-1 (N-4)";
    for (const [nom, v] of [["JavaScript", js], ["Go", go]]) {
      if (!v) continue;
      expect([v.code, v.doc.verdict, v.doc.exit_code, v.doc.incomplete_reasons], nom).to.deep.equal([3, "incomplet", 3, ["piece_essai"]]);
      expect(v.doc.failed_checks, nom).to.deep.equal([]);
      expect(v.doc.blocking_unexecuted, nom).to.deep.equal([]);
      expect(v.doc.controls.every((c) => c.status === "reussi"), nom).to.equal(true);
      expect(v.doc.inputs.required_controls, nom).to.deep.equal([]);
      expect(v.lisible, nom).to.include(`\nRésultat      : INCOMPLET — repose sur des pièces d'essai : ${pieces}\n`);
    }
    // Les attendus des vecteurs disent la même chose, pour chacun des dossiers où rien n'échoue.
    const attendus = fs.readdirSync(DOSSIERS).map((nom) => [nom, lireJSON(DOSSIERS, nom, "attendu.json")]);
    const valides = attendus.filter(([, a]) => a.valid === true);
    expect(valides.length).to.equal(48);
    for (const [nom, a] of valides) {
      expect(a.exit_code, nom).to.equal(3);
      expect(a.warnings.some((id) => ESSAI.includes(id)), `${nom} : aucun avertissement de pièce d'essai`).to.equal(true);
    }
    for (const [nom, a] of attendus.filter(([, a]) => a.valid === false)) expect(a.exit_code, nom).to.equal(1);
    expect(attendus.some(([, a]) => a.exit_code === 0)).to.equal(false);
    if (!go) enAttenteSansBinaire(this);
  });

  it("EX-8.12 : incomplete_reasons dit pourquoi, dans l'ordre fixé, et seulement sous le verdict incomplet : pièce d'essai seule, exigence seule (jamais sur un dossier publié), les deux, liste vide pour un dossier invalide ; les deux implémentations concordent", function () {
    const cas = [
      [[COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE], 3, ["piece_essai"]],
      [[COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE, "--exiger", "4"], 3, ["exigence_non_remplie", "piece_essai"]],
      [[COMPLET, "--ancres", ANCRES_TEST, "--exiger", "5"], 3, ["exigence_non_remplie", "piece_essai"]],
      // Complément du 2026-12-27 (EX-6.26) : vérifié sans ancres, la confiance non ancrée vient en dernier.
      [[path.join(CT1, "dossiers", "valide-seq-7"), "--exiger", "4,5,8"], 3, ["exigence_non_remplie", "piece_essai", "confiance_non_ancree"]],
      [[path.join(CT1, "dossiers", "valide-seq-7")], 3, ["piece_essai", "confiance_non_ancree"]],
      [[path.join(DOSSIERS, "non-execute-n3-cle-non-ancree"), "--ancres", path.join(CT6, "ancres", "ancres-cle-non-ancree.json"), "--entetes-bitcoin", CHAINE], 3, ["piece_essai", "confiance_non_ancree"]],
      [[path.join(CT1, "dossiers", "invalide-hash-faux")], 1, []],
      [[path.join(DOSSIERS, "invalide-t2-jeton-autre-manifeste"), "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE, "--exiger", "4"], 1, []],
    ];
    let go = null;
    for (const [args, code, raisons] of cas) {
      const r = deux(args);
      go = r.go;
      for (const [nom, v] of [["JavaScript", r.js], ["Go", r.go]]) {
        if (!v) continue;
        expect([v.code, v.doc.incomplete_reasons], `${nom} : ${args.slice(1).join(" ")}`).to.deep.equal([code, raisons]);
        expect(v.doc.incomplete_reasons.length > 0, nom).to.equal(v.doc.verdict === "incomplet");
      }
      if (r.go) expect(r.go.doc.incomplete_reasons).to.deep.equal(r.js.doc.incomplete_reasons);
    }
    // Un rapport antérieur au complément n'a pas le membre : le schéma l'admet encore (EX-8.12, compatibilité).
    const ancien = rapportJSON([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]).doc;
    delete ancien.incomplete_reasons;
    expect(J.validerSchema(ancien, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS })).to.deep.equal([]);
    // Mais un membre qui contredit le verdict est refusé.
    const faux = rapportJSON([path.join(CT1, "dossiers", "invalide-hash-faux")]).doc;
    faux.incomplete_reasons = ["piece_essai"];
    expect(J.validerSchema(faux, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS }).length).to.be.greaterThan(0);
    const vide = structuredClone(ancien);
    vide.incomplete_reasons = [];
    expect(J.validerSchema(vide, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS }).length).to.be.greaterThan(0);
    if (!go) enAttenteSansBinaire(this);
  });

  it("EX-A.11 : un dossier construit au moment de l'essai avec une clé d'enregistreur, des approbateurs et une autorité d'horodatage tirés au hasard rend le code 0, verdict valide, sans avertissement de pièce d'essai, dans les deux implémentations ; le même dossier dont une seule pièce est une pièce d'essai (clé d'enregistreur rec-test-01 ; approbateur Hardhat ajouté au-dessus du seuil ; autorité de test dans les ancres) rend le code 3 à chaque fois (EX-6.26 : une seule pièce suffit)", function () {
    const rep = tmp("noortrace-ct6-aleatoire-");
    try {
      const reel = dossierAleatoire();
      const juger = (nom, d, attendu) => {
        const { dossier, ancres } = ecrireDossier(d, path.join(rep, nom));
        const r = deux([dossier, "--ancres", ancres]);
        for (const [impl, v] of [["JavaScript", r.js], ["Go", r.go]]) {
          if (!v) continue;
          const quoi = `${nom}, ${impl}`;
          expect([v.code, v.doc.verdict, v.doc.incomplete_reasons], quoi).to.deep.equal(attendu.code === 0 ? [0, "valide", []] : [3, "incomplet", ["piece_essai"]]);
          expect(v.doc.failed_checks, quoi).to.deep.equal([]);
          expect(v.doc.blocking_unexecuted, quoi).to.deep.equal([]);
          expect(v.doc.controls.map((c) => c.status), quoi).to.deep.equal(["reussi", "reussi", "reussi", "reussi", "non_execute", "reussi", "reussi", "non_execute"]);
          expect(v.doc.controls.filter((c) => c.status === "non_execute").map((c) => c.reason), quoi).to.deep.equal(["hors_perimetre_version", "hors_perimetre_version"]);
          expect(v.doc.warnings.filter((w) => ESSAI.includes(w.id)).map((w) => [w.id, w.check]), quoi).to.deep.equal(attendu.essai);
          expect(v.doc.facts.recorder_keys.source, quoi).to.equal("ancres");
          // Complément du 2026-11-23 (EX-6.8) : l'énoncé marque chaque pièce d'essai qu'il nomme, et elle seule.
          for (const [langue, M] of [["fr", MENTION_FR], ["en", MENTION_EN]]) {
            const e = v.doc.statement[langue];
            expect(e.split(M).length - 1, `${quoi} : mentions (${langue})`).to.equal(attendu.marques ? attendu.marques[langue].length : 0);
            for (const m of attendu.marques?.[langue] ?? []) expect(e, `${quoi} (${langue})`).to.include(m + M);
          }
          if (attendu.code === 0) expect(v.lisible, quoi).to.include("\nRésultat      : VALIDE — aucune vérification en échec, aucune vérification non exécutée sans raison admise\n");
          else expect(v.lisible, quoi).to.include(`\nRésultat      : INCOMPLET — repose sur des pièces d'essai : ${attendu.essai.map(([id, check]) => `${id} (${check})`).join(", ")}\n`);
        }
        if (r.go) {
          expect(r.go.doc.controls.map((c) => [c.number, c.status, c.reason])).to.deep.equal(r.js.doc.controls.map((c) => [c.number, c.status, c.reason]));
          expect(r.go.doc.warnings.map((w) => [w.id, w.check])).to.deep.equal(r.js.doc.warnings.map((w) => [w.id, w.check]));
          expect(r.go.doc.statement).to.deep.equal(r.js.doc.statement);
        }
        return r;
      };
      const r0 = juger("reel", reel, { code: 0, essai: [] });
      // Aucune valeur de la table d'EX-6.23 dans le dossier réel : clé, approbateurs, autorité tirés au hasard.
      expect(V.estCleEnregistreurEssai(reel.cles.keys[0].public_key)).to.equal(false);
      for (const a of reel.approbateurs) expect(V.estApprobateurEssai(a)).to.equal(false);
      expect(r0.js.doc.facts.approval.approvers).to.deep.equal(reel.approbateurs);
      // Une seule pièce remplacée, à chaque fois : la clé de l'événement (et du manifeste, la même), un approbateur
      // de trop (deux approbateurs hors liste suffisent au seuil : le contrôle 7 garde sa valeur de preuve, EX-6.25,
      // et le verdict est pourtant incomplet, EX-6.26), l'autorité d'horodatage.
      juger("cle-essai", reel.variantes.cleEnregistreurEssai(), { code: 3, essai: [["AV-N-1", "E-8"]], marques: { fr: ["clé d'enregistreur rec-reel-01"], en: ["recorder key rec-reel-01"] } });
      const hardhat1 = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
      const trop = juger("approbateur-essai", reel.variantes.approbateurEssaiEnTrop(), { code: 3, essai: [["AV-N-2", "E-9"]], marques: { fr: [hardhat1], en: [hardhat1] } });
      expect(V.controlesSansValeur(trop.js.doc)).to.deep.equal([]);
      expect(trop.js.doc.facts.approval.approvers).to.have.length(3);
      juger("autorite-essai", reel.variantes.autoriteEssai(), { code: 3, essai: [["AV-T-5", "T-7"]], marques: { fr: ["selon AC de test CT-6"], en: ["according to AC de test CT-6"] } });
      if (!r0.go) enAttenteSansBinaire(this);
    } finally {
      fs.rmSync(rep, { recursive: true, force: true });
    }
  });

  it("EX-6.26 (complément du 2026-12-27 ; audit du 2026-12-01, constats V-1 et V-2) : un dossier aux clés tirées au hasard ne reçoit le verdict valide qu'avec les ancres du réviseur ; sans ancres, avec des ancres sans clé d'enregistreur, ou signé par la clé d'essai face à des ancres qui ne la connaissent pas, il est incomplet, code 3, raison confiance_non_ancree, dans les deux implémentations", function () {
    const rep = tmp("noortrace-ct6-non-ancre-");
    try {
      const reel = dossierAleatoire();
      const a = ecrireDossier(reel, path.join(rep, "reel"));
      const c = ecrireDossier(reel.variantes.cleEnregistreurEssai(), path.join(rep, "cle-essai"));
      const ecrire = (nom, objet) => {
        const f = path.join(rep, nom);
        fs.writeFileSync(f, JSON.stringify(objet));
        return f;
      };
      const ancresReel = JSON.parse(fs.readFileSync(a.ancres, "utf8"));
      const ancresEssai = JSON.parse(fs.readFileSync(c.ancres, "utf8"));
      const sansCles = ecrire("ancres-sans-cles.json", { ...ancresReel, recorders: [] });
      const essaiSansCles = ecrire("ancres-essai-sans-cles.json", { ...ancresEssai, recorders: [] });
      // Les ancres du réviseur connaissent le journal, mais sous un autre identifiant de clé : le contrôle 6 n'est
      // pas exécuté (N-3, ancre_absente), et la clé d'essai du dossier n'est alors jamais annoncée (constat V-2).
      const autreCle = ecrire("ancres-autre-cle.json", { ...ancresEssai, recorders: [{ ...ancresEssai.recorders[0], key_id: "rec-autre-99", public_key: ancresReel.recorders[0].public_key }] });
      const CLE = "clé d'enregistreur prise dans le dossier, non dans les ancres";
      const cas = [
        ["dossier réel, ses ancres", [a.dossier, "--ancres", a.ancres], 0, "valide", [], null],
        ["dossier réel, sans ancres", [a.dossier], 3, "incomplet", ["confiance_non_ancree"], `contrôle(s) non exécuté(s) faute d'ancre : 4, ${CLE}`],
        ["dossier réel, ancres sans clé d'enregistreur", [a.dossier, "--ancres", sansCles], 3, "incomplet", ["confiance_non_ancree"], CLE],
        ["clé d'essai, sans ancres", [c.dossier], 3, "incomplet", ["piece_essai", "confiance_non_ancree"], `contrôle(s) non exécuté(s) faute d'ancre : 4, ${CLE}`],
        ["clé d'essai, ancres sans clé d'enregistreur", [c.dossier, "--ancres", essaiSansCles], 3, "incomplet", ["piece_essai", "confiance_non_ancree"], CLE],
        ["clé d'essai, ancres d'un autre identifiant de clé", [c.dossier, "--ancres", autreCle], 3, "incomplet", ["confiance_non_ancree"], "contrôle(s) non exécuté(s) faute d'ancre : 6"],
      ];
      let go = null;
      for (const [nom, args, code, verdict, raisons, membre] of cas) {
        const r = deux(args);
        go = r.go;
        for (const [impl, v] of [["JavaScript", r.js], ["Go", r.go]]) {
          if (!v) continue;
          const quoi = `${nom}, ${impl}`;
          expect([v.code, v.doc.verdict, v.doc.exit_code, v.doc.incomplete_reasons], quoi).to.deep.equal([code, verdict, code, raisons]);
          expect(v.doc.failed_checks, quoi).to.deep.equal([]);
          expect(v.doc.blocking_unexecuted, quoi).to.deep.equal([]);
          expect(J.validerSchema(v.doc, SCHEMAS[V.ID_SCHEMA_RAPPORT], { registre: SCHEMAS }), quoi).to.deep.equal([]);
          const resultat = v.lisible.split("\n").find((l) => l.startsWith("Résultat"));
          if (membre === null) expect(resultat, quoi).to.equal("Résultat      : VALIDE — aucune vérification en échec, aucune vérification non exécutée sans raison admise");
          else expect(resultat.endsWith(`confiance non ancrée par le réviseur : ${membre}`), `${quoi} : ${resultat}`).to.equal(true);
        }
        if (r.go) expect(JSON.stringify(r.go.doc.incomplete_reasons), nom).to.equal(JSON.stringify(r.js.doc.incomplete_reasons));
      }
      // La fonction de lecture du rapport rend les mêmes faits que le verdict.
      const sans = rapportJSON([a.dossier]).doc;
      expect(V.confianceNonAncree(sans)).to.deep.equal({ controles: [4], cles_du_dossier: true, vrai: true });
      expect(V.confianceNonAncree(rapportJSON([a.dossier, "--ancres", a.ancres]).doc)).to.deep.equal({ controles: [], cles_du_dossier: false, vrai: false });
      // Rapport lisible en anglais : même membre, mêmes numéros.
      expect(lancer([a.dossier, "--langue", "en"]).stdout).to.include("\nResult        : INCOMPLETE — trust not anchored by the reviewer: control(s) not run for want of an anchor: 4, recorder key taken from the folder, not from the anchors\n");
      if (!go) enAttenteSansBinaire(this);
    } finally {
      fs.rmSync(rep, { recursive: true, force: true });
    }
  });

  it("EX-6.8 (complément du 2026-11-23) : l'énoncé de valide-seq-7-complet fait suivre chaque pièce d'essai qu'il nomme de « (pièce d'essai, sans valeur de preuve hors des essais) » (clés rec-test-01 et rec-test-02, les deux approbateurs, l'autorité AC de test CT-6, le registre noortrace-2124-dev), le réseau regtest avec les mêmes mots, dans les deux langues et les deux implémentations ; les détails d'EX-6.24 disent « sans valeur de preuve hors des essais »", function () {
    const r = deux([COMPLET, "--ancres", ANCRES_TEST, "--entetes-bitcoin", CHAINE]);
    const a = lireJSON(COMPLET, "attendu.json");
    const ev = lireJSON(COMPLET, "evenement.json");
    for (const [impl, v] of [["JavaScript", r.js], ["Go", r.go]]) {
      if (!v) continue;
      const fr = v.doc.statement.fr;
      const en = v.doc.statement.en;
      expect(v.doc.statement, impl).to.deep.equal(a.statement);
      for (const m of [`clé d'enregistreur rec-test-01${MENTION_FR} et le manifeste par la clé rec-test-02${MENTION_FR}, clés fournies`, `${ev.approval.approvers[0]}${MENTION_FR} et ${ev.approval.approvers[1]}${MENTION_FR} (2 signatures`, `selon AC de test CT-6${MENTION_FR} (unité TSA de test CT-6)`, ` ; sur le registre noortrace-2124-dev${MENTION_FR}, la clôture`, `pour la clé d'enregistreur rec-test-02${MENTION_FR}, que le réviseur tient pour la clé de chaîne de rec-test-02${MENTION_FR} ;`, "réseau regtest), sous 20 blocs", " UTC (réseau d'essai, sans valeur de preuve hors des essais) ; sur le registre"]) expect(fr, impl).to.include(m);
      for (const m of [`recorder key rec-test-01${MENTION_EN} and the manifest by key rec-test-02${MENTION_EN}, keys given`, `${ev.approval.approvers[0]}${MENTION_EN} and ${ev.approval.approvers[1]}${MENTION_EN} (2 signatures`, `according to AC de test CT-6${MENTION_EN} (unit TSA de test CT-6)`, `; on registry noortrace-2124-dev${MENTION_EN}, the closing`, `for recorder key rec-test-02${MENTION_EN}, which the reviewer holds as the chain key of rec-test-02${MENTION_EN};`, " UTC (test network, no evidential value outside tests); on registry"]) expect(en, impl).to.include(m);
      expect(fr.split(MENTION_FR).length - 1, impl).to.equal(8);
      expect(en.split(MENTION_EN).length - 1, impl).to.equal(8);
      expect(fr, impl).to.not.include("valeur probante");
      for (const w of v.doc.warnings.filter((x) => ESSAI.includes(x.id))) {
        expect(w.detail, `${impl} ${w.id}`).to.match(/sans valeur de preuve hors des essais$/);
        expect(w.detail, `${impl} ${w.id}`).to.not.include("probante");
      }
    }
    if (r.go) expect(r.go.doc.statement).to.deep.equal(r.js.doc.statement);
    else enAttenteSansBinaire(this);
  });
});

// ---------------------------------------------------------------------------
describe("CT-6 : capture d'une chaîne post-quantique (spec/vecteurs/ct-6/registre/capture-post-quantique, consensus noor/v2/bft et double signature des transactions exigée)", function () {
  this.timeout(600000);
  const PQ = path.join(CT6, "registre", "capture-post-quantique");
  const BIN = process.env.NOORTRACE_VERIFIER_BIN && fs.existsSync(process.env.NOORTRACE_VERIFIER_BIN) ? process.env.NOORTRACE_VERIFIER_BIN : null;
  const ATTENDU = lireJSON(PQ, "attendu.json");
  const ARGS = [path.join(PQ, "dossier"), "--ancres", path.join(PQ, "ancres.json")];
  const juger = (doc, code) => {
    expect(code).to.equal(ATTENDU.exit_code);
    expect(doc.verdict).to.equal(ATTENDU.verdict);
    expect(doc.incomplete_reasons).to.deep.equal(ATTENDU.incomplete_reasons);
    expect(doc.failed_checks).to.deep.equal([]);
    expect(doc.controls.map((c) => ({ number: c.number, status: c.status, reason: c.reason }))).to.deep.equal(ATTENDU.controls);
    expect(doc.checks.filter((c) => c.id.startsWith("R-")).map((c) => ({ id: c.id, status: c.status }))).to.deep.equal(ATTENDU.checks_r);
  };
  /** Copie du dossier où un octet de la signature ML-DSA-65 d'un précommit du premier certificat est changé. */
  const dossierAltere = () => {
    const d = tmp("noortrace-verificateur-pq-");
    fs.cpSync(path.join(PQ, "dossier"), d, { recursive: true });
    const f = path.join(d, "certificat-commit.json");
    const doc = JSON.parse(fs.readFileSync(f, "utf8"));
    const ligne = JSON.parse(doc.certificates[0].precommits[0].line);
    const sig = Buffer.from(ligne.sigPq, "base64");
    sig[100] ^= 1;
    ligne.sigPq = sig.toString("base64");
    doc.certificates[0].precommits[0].line = JSON.stringify(ligne);
    fs.writeFileSync(f, JSON.stringify(doc));
    return d;
  };

  it("les pièces sont celles d'une chaîne post-quantique : chaque ligne signée des trois certificats est du domaine noor/v2/bft et porte sig et sigPq, le jeu de validateurs porte quatre clés ML-DSA-65, chaque transaction des six blocs capturés est sous l'enveloppe 0x4E dans la proposition, la genèse exige la double signature", function () {
    const certificats = lireJSON(PQ, "dossier", "certificat-commit.json").certificates;
    expect(certificats.length).to.equal(3);
    for (const c of certificats) {
      for (const l of [c.proposal.line, ...c.precommits.map((p) => p.line)]) {
        const ligne = JSON.parse(l);
        expect(ligne.domain).to.equal("noor/v2/bft");
        expect(Buffer.from(ligne.sig, "base64").length).to.be.greaterThan(0);
        expect(Buffer.from(ligne.sigPq, "base64").length).to.equal(3309);
      }
    }
    const jeu = lireJSON(PQ, "dossier", "validateurs.json");
    const membres = JSON.stringify(jeu).match(/"pqPubKeyHex":"0x[0-9a-f]{3904}"/g) ?? [];
    expect(membres.length).to.be.at.least(4);
    let transactions = 0;
    for (const f of fs.readdirSync(path.join(PQ, "captures")).filter((x) => /^certificat-\d+\.json$/.test(x))) {
      const c = lireJSON(PQ, "captures", f);
      const ligne = JSON.parse((c.result ?? c).proposal.line);
      for (const t of ligne.body?.txsRaw ?? ligne.txsRaw) {
        expect(Buffer.from(t, "base64")[0], f).to.equal(0x4e);
        transactions += 1;
      }
    }
    expect(transactions).to.equal(6);
    const genese = lireJSON(PQ, "genese.json");
    expect(genese.pqTxRequired).to.equal(true);
    expect(genese.alloc.every((e) => /^0x[0-9a-f]{3904}$/.test(e.pqPubKey))).to.equal(true);
  });

  it("vérificateur de référence : code 3, verdict incomplet (piece_essai), contrôles et vérifications R-1 à R-10 d'attendu.json ; une signature ML-DSA-65 altérée dans un précommit : le contrôle 8 échoue", function () {
    const r = rapportJSON(ARGS);
    juger(r.doc, r.code);
    const d = dossierAltere();
    try {
      const a = rapportJSON([d, "--ancres", path.join(PQ, "ancres.json")]);
      expect(a.code).to.equal(1);
      expect(a.doc.controls.find((c) => c.number === 8).status).to.equal("echoue");
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it("binaire Go : mêmes attendus, et même échec du contrôle 8 sur la signature ML-DSA-65 altérée", function () {
    if (!BIN) {
      (this.currentTest ?? this.test).title += " — en attente : binaire Go de CT-6 absent (NOORTRACE_VERIFIER_BIN) ; vérificateur JavaScript jugé";
      this.skip();
    }
    const lancerGo = (args) => {
      const r = spawnSync(BIN, [...args, "--json"], { encoding: "utf8", cwd: PROJECT_ROOT, maxBuffer: 64 * 1024 * 1024 });
      return { code: r.status, doc: JSON.parse(r.stdout) };
    };
    const r = lancerGo(ARGS);
    juger(r.doc, r.code);
    const d = dossierAltere();
    try {
      const a = lancerGo([d, "--ancres", path.join(PQ, "ancres.json")]);
      expect(a.code).to.equal(1);
      expect(a.doc.controls.find((c) => c.number === 8).status).to.equal("echoue");
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });
});

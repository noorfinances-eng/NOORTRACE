// Forme lisible de la signature d'approbation (CT-1 §6.3, complément du
// 2026-12-27 ; audit du 2026-12-01, constat W-4) : l'approbateur signe par
// personal_sign un texte ASCII de six lignes que son portefeuille affiche, au
// lieu des 32 octets opaques de D_A. Les deux formes valent à la vérification ;
// le noyau, le vérificateur de référence, le service d'approbation et
// l'enregistreur lisent le même texte, octet pour octet.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { Wallet, hashMessage } from "ethers";

import * as N from "../paquets/noyau/src/index.mjs";
import * as J from "../scripts/lib/journal.mjs";
import { formeDuVote } from "../paquets/approbation/src/signatures.mjs";
import { verifierRemise as verifierRemiseEnregistreur } from "../paquets/enregistreur/src/approbations.mjs";

const RACINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const lire = (rel) => JSON.parse(fs.readFileSync(path.join(RACINE, rel), "utf8"));
const V = lire("test/fixtures/approbation-texte/vecteur.json");
const CLES = lire("spec/vecteurs/ct-1/cles/cles-test.json");
const COMPTES = new Map(CLES.approbateurs.comptes.map((c) => [c.adresse, c.cle_privee]));
const SEQ7 = lire("spec/vecteurs/ct-1/journal-valide/evenements.json").find((e) => e.seq === 7);
const graine = (id) => N.sha256(N.utf8(`noortrace/vecteurs/v0/cle-enregistreur/${id}`));
const INDEX = N.indexerCles(lire("spec/vecteurs/ct-1/journal-valide/cles.json"), {});

describe("approbation : forme lisible de la signature (CT-1 §6.3, complément du 2026-12-27, constat W-4)", function () {
  it("CT-1 §6.3 (complément du 2026-12-27) : le texte T_A est six lignes ASCII, identiques dans le noyau et le vérificateur de référence", function () {
    expect(N.objetApprobation(SEQ7)).to.deep.equal(V.A);
    const t = N.texteApprobation(V.A);
    expect(t).to.equal(V.texte);
    expect(J.texteApprobation(V.A)).to.equal(V.texte);
    expect(t.split("\n")).to.deep.equal([
      "noortrace/approbation/v1",
      "Decision: approuve",
      "Ticket: apr-2201",
      `Organisation: ${V.A.org_id}`,
      `Journal: ${V.A.journal_id}`,
      `Demande: ${V.A.request_hash}`,
    ]);
    expect(t).to.match(/^[\x20-\x7e\n]+$/);
    expect(t.endsWith("\n")).to.equal(false);
    const octets = N.utf8(t);
    expect(octets.length).to.equal(V.longueur);
    expect(N.octetsVersHex(octets)).to.equal(V.personal_sign);
    // Le condensé que signe le portefeuille : celui d'ethers pour ce texte.
    expect(N.octetsVersHex(N.messageEip191Texte(octets))).to.equal(V.eip191);
    expect(hashMessage(t)).to.equal(V.eip191);
    expect(J.condenseEIP191TexteApprobation(V.A)).to.equal(V.eip191);
    // Rien de commun avec le condensé signé sous la forme d'origine.
    expect(V.eip191).to.not.equal(J.condenseEIP191Approbation(V.A));
  });

  it("CT-1 §6.3 (complément du 2026-12-27) : la signature du texte est celle d'un portefeuille (ethers), reproduite par le noyau, et recouvre l'approbateur", async function () {
    for (let i = 0; i < V.approvers.length; i++) {
      const cle = COMPTES.get(V.approvers[i]);
      expect(await new Wallet(cle).signMessage(V.texte)).to.equal(V.signatures[i]);
      expect(N.signerApprobationTexte(N.hexVersOctets(cle, 32), V.A)).to.equal(V.signatures[i]);
      expect(N.formeApprobation(V.A, V.signatures[i], V.approvers[i])).to.equal("texte");
      expect(N.formeApprobation(V.A, V.signatures_condense[i], V.approvers[i])).to.equal("condense");
      expect(N.verifierApprobation(V.A, V.signatures[i], V.approvers[i])).to.equal(true);
      expect(J.verifierSignatureApprobation(V.A, V.signatures[i], V.approvers[i])).to.deep.equal({ ok: true, adresse: V.approvers[i], raison: null, forme: "texte" });
      expect(J.verifierSignatureApprobation(V.A, V.signatures_condense[i], V.approvers[i]).forme).to.equal("condense");
      expect(formeDuVote(V.A, V.signatures[i], V.approvers[i])).to.equal("texte");
      // La signature d'un autre approbateur, ou d'un autre texte, ne vaut pas.
      const autre = V.approvers[(i + 1) % V.approvers.length];
      expect(N.formeApprobation(V.A, V.signatures[i], autre)).to.equal(null);
      expect(J.verifierSignatureApprobation(V.A, V.signatures[i], autre).ok).to.equal(false);
      for (const [champ, valeur] of [["decision", "refuse"], ["ticket", "apr-2202"], ["org_id", "0x" + "11".repeat(32)], ["journal_id", "0x" + "22".repeat(32)], ["request_hash", "0x" + "33".repeat(32)]]) {
        const B = { ...V.A, [champ]: valeur };
        expect(N.formeApprobation(B, V.signatures[i], V.approvers[i]), champ).to.equal(null);
        expect(J.verifierSignatureApprobation(B, V.signatures[i], V.approvers[i]).ok, champ).to.equal(false);
        expect(formeDuVote(B, V.signatures[i], V.approvers[i]), champ).to.equal(null);
      }
      // Forme haute (s ← n − s) : refusée, comme sous la forme d'origine.
      const haute = N.octetsVersHex(N.formeHauteEip191(N.hexVersOctets(V.signatures[i])));
      expect(N.formeApprobation(V.A, haute, V.approvers[i])).to.equal(null);
      expect(J.verifierSignatureApprobation(V.A, haute, V.approvers[i]).ok).to.equal(false);
    }
  });

  it("CT-1 §6.3 (complément du 2026-12-27) : sans forme lisible (ticket hors de l'ASCII imprimable, champ hors grammaire), seul le condensé existe", function () {
    const sans = [
      { ticket: "apr\n2201" }, { ticket: "apr-é" }, { ticket: " apr-2201" }, { ticket: "apr-2201 " }, { ticket: "" }, { ticket: "a".repeat(129) }, { ticket: "apr\t1" }, { ticket: 7 },
      { decision: "Approuve" }, { decision: "" }, { decision: "approuve\nTicket: x" }, { decision: "a".repeat(17) },
      { org_id: V.A.org_id.toUpperCase() }, { journal_id: "0x12" }, { request_hash: null },
    ];
    for (const s of sans) {
      const B = { ...V.A, ...s };
      expect(N.texteApprobation(B), JSON.stringify(s)).to.equal(null);
      expect(J.texteApprobation(B), JSON.stringify(s)).to.equal(null);
    }
    for (const x of [null, undefined, "A", 3, []]) {
      expect(N.texteApprobation(x)).to.equal(null);
      expect(J.texteApprobation(x)).to.equal(null);
    }
    expect(() => N.signerApprobationTexte(N.hexVersOctets(COMPTES.get(V.approvers[0]), 32), { ...V.A, ticket: "apr-é" })).to.throw(TypeError, /sans forme lisible/);
    // Bornes admises : 128 caractères, espace intérieure, tout l'ASCII imprimable.
    for (const ticket of ["a".repeat(128), "apr 2201", "!~", "x"]) {
      expect(N.texteApprobation({ ...V.A, ticket }), ticket).to.equal(J.texteApprobation({ ...V.A, ticket }));
      expect(N.texteApprobation({ ...V.A, ticket }).split("\n")[2]).to.equal(`Ticket: ${ticket}`);
    }
    // Un ticket sans forme lisible reste signable et vérifiable sous la forme d'origine.
    const B = { ...V.A, ticket: "apr-é" };
    const cle = N.hexVersOctets(COMPTES.get(V.approvers[0]), 32);
    expect(N.formeApprobation(B, N.signerApprobation(cle, B), V.approvers[0])).to.equal("condense");
  });

  it("CT-1 §11.4, E-9 (complément du 2026-12-27) : une décision signée sous la forme lisible, ou sous les deux formes mêlées, passe les onze contrôles ; inversée ou sur un autre ticket, E-9 échoue", function () {
    const sceller = (f) => {
      const e = structuredClone(SEQ7);
      f(e);
      return N.scellerEvenement(e, graine(e.recorder_key_id));
    };
    const enEchec = (e) => Object.entries(N.controlerEvenement(e, { indexCles: INDEX }).controles).filter(([, r]) => r.statut === "echoue").map(([id]) => id);
    expect(enEchec(structuredClone(SEQ7))).to.deep.equal([]);
    const lisible = sceller((e) => (e.approval.signatures = [...V.signatures]));
    expect(enEchec(lisible)).to.deep.equal([]);
    expect(enEchec(sceller((e) => (e.approval.signatures = [V.signatures[0], V.signatures_condense[1]])))).to.deep.equal([]);
    expect(enEchec(sceller((e) => (e.approval.signatures = [V.signatures[1], V.signatures[0]])))).to.deep.equal(["E-9"]);
    const autre = sceller((e) => {
      e.approval.signatures = [...V.signatures];
      e.approval.ticket = "apr-2202";
      e.policy.ticket = "apr-2202";
    });
    expect(enEchec(autre)).to.deep.equal(["E-9"]);
    // Le vérificateur de référence rend le même verdict sur les mêmes événements.
    const SCHEMAS = J.registreSchemas([lire("spec/schemas/evenement-v0.schema.json")]);
    const cles = lire("spec/vecteurs/ct-1/journal-valide/cles.json");
    const refEnEchec = (e) => Object.entries(J.controlesEvenement(e, { schemas: SCHEMAS, cles })).filter(([, r]) => r.ok === false).map(([id]) => id);
    expect(refEnEchec(structuredClone(SEQ7))).to.deep.equal([]);
    expect(refEnEchec(lisible)).to.deep.equal([]);
    expect(refEnEchec(autre)).to.deep.equal(["E-9"]);
    expect(J.controlesEvenement(lisible, { schemas: SCHEMAS, cles })["E-9"]).to.deep.include({ ok: true, execute: true });
  });

  it("CT-3 EX-9.11, SG-5 (complément du 2026-12-27) : le service d'approbation reconnaît la forme sous laquelle un vote est signé", function () {
    for (let i = 0; i < 2; i++) {
      const champs = { decision: V.A.decision, ticket: V.A.ticket, request_hash: V.A.request_hash, org_id: V.A.org_id, journal_id: V.A.journal_id };
      expect(formeDuVote(champs, V.signatures[i], V.approvers[i])).to.equal("texte");
      expect(formeDuVote(champs, V.signatures_condense[i], V.approvers[i])).to.equal("condense");
      expect(formeDuVote({ ...champs, decision: "refuse" }, V.signatures[i], V.approvers[i])).to.equal(null);
    }
  });

  it("CT-3 EX-9.11, SG-5 (complément du 2026-12-27) : l'enregistreur admet une remise dont chaque signature est celle du texte lisible, ou celle du condensé ; une signature du texte d'une autre décision est refusée (SG-5, signature_invalide)", function () {
    const politique = () => ({ approval: { expire_after_ms: 3600000, rules: { separation: { self_approval: "permise", identities: [] } } } });
    const retenue = { hash: V.A.request_hash, ts: "2026-01-01T00:00:00.000Z", code: { policy_version: "V-1" }, delegation: { launched_by: "demandeur" } };
    const ctx = { index: { retenues: new Map([[V.A.ticket, [retenue]]]), decisions: new Map() }, org_id: V.A.org_id, journal_id: V.A.journal_id, instant: N.decoderHorodatage("2026-01-01T00:10:00.000Z"), politique };
    const remise = (signatures, decision = V.A.decision) => ({
      remise_id: `${V.A.ticket}/1`,
      ticket: V.A.ticket,
      approval: { decision, ticket: V.A.ticket, request_hash: V.A.request_hash, threshold: { required: 2, size: 3 }, approvers: [...V.approvers], signatures, reason: null },
      approver_set: { threshold: { required: 2, size: 3 }, members: CLES.approbateurs.comptes.map((c) => c.adresse), source: "jeu statique de la politique x" },
    });
    expect(verifierRemiseEnregistreur(remise([...V.signatures]), ctx), "forme lisible").to.include({ ok: true });
    expect(verifierRemiseEnregistreur(remise([...V.signatures_condense]), ctx), "forme condensée").to.include({ ok: true });
    expect(verifierRemiseEnregistreur(remise([V.signatures[0], V.signatures_condense[1]]), ctx), "formes mêlées").to.include({ ok: true });
    expect(verifierRemiseEnregistreur(remise([V.signatures[1], V.signatures[0]]), ctx), "signatures inversées").to.include({ ok: false, verification: "SG-5", raison: "signature_invalide" });
    expect(verifierRemiseEnregistreur(remise([...V.signatures], "refuse"), ctx), "texte d'une autre décision").to.include({ ok: false, verification: "SG-5", raison: "signature_invalide" });
  });

  it("CT-3 EX-9.7 (complément du 2026-12-27 ; audit du 2026-12-01, constat W-4) : en production, l'enregistreur ne scelle qu'une remise dont chaque signature porte sur le texte lisible ; une seule signature sur D_A la fait refuser (SG-5, signature_invalide)", function () {
    const politique = () => ({ approval: { expire_after_ms: 3600000, rules: { separation: { self_approval: "permise", identities: [] } } } });
    const retenue = { hash: V.A.request_hash, ts: "2026-01-01T00:00:00.000Z", code: { policy_version: "V-1" }, delegation: { launched_by: "demandeur" } };
    const ctx = { index: { retenues: new Map([[V.A.ticket, [retenue]]]), decisions: new Map() }, org_id: V.A.org_id, journal_id: V.A.journal_id, instant: N.decoderHorodatage("2026-01-01T00:10:00.000Z"), politique, texte_exige: true };
    const remise = (signatures) => ({
      remise_id: `${V.A.ticket}/1`,
      ticket: V.A.ticket,
      approval: { decision: V.A.decision, ticket: V.A.ticket, request_hash: V.A.request_hash, threshold: { required: 2, size: 3 }, approvers: [...V.approvers], signatures, reason: null },
      approver_set: { threshold: { required: 2, size: 3 }, members: CLES.approbateurs.comptes.map((c) => c.adresse), source: "jeu statique de la politique x" },
    });
    expect(verifierRemiseEnregistreur(remise([...V.signatures]), ctx), "forme lisible").to.include({ ok: true });
    expect(verifierRemiseEnregistreur(remise([...V.signatures_condense]), ctx), "forme condensée").to.include({ ok: false, verification: "SG-5", raison: "signature_invalide" });
    expect(verifierRemiseEnregistreur(remise([V.signatures[0], V.signatures_condense[1]]), ctx), "formes mêlées").to.include({ ok: false, verification: "SG-5", raison: "signature_invalide" });
    expect(verifierRemiseEnregistreur(remise([...V.signatures_condense]), { ...ctx, texte_exige: false }), "hors production").to.include({ ok: true });
  });
});

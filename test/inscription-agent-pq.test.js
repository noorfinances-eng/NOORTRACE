// Inscription des clients sur une chaîne où la double signature des
// transactions est exigée (noorchain 2.1 ; CT-4 EX-8.15, complément du
// 2026-12-28). L'agent d'inscription et l'outil de référence
// scripts/registre/noortrace-registre.mjs conduisent chacun un client, pas 1
// à 6, devant le pont de test/fixtures/inscription/reseau-essai.mjs réglé en
// mode « enveloppe exigée » : le pont tient lieu du registre natif NOORPQREG,
// vérifie chaque liaison et chaque enveloppe comme le nœud, refuse toute
// transaction nue, puis relaie la transaction intérieure au réseau Hardhat.
//
// Les deux écritures de l'enveloppe sont indépendantes (composant d'ancrage
// pour l'agent, scripts/lib/enveloppe-pq.mjs pour l'outil). Les graines sont
// des graines de TEST publiques, dérivées d'un libellé (development_label).

import { expect } from "chai";
import crypto from "node:crypto";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { SignataireChaineFichier } from "@noortrace/ancrage/registre";
import * as R from "@noortrace/ancrage/registre";
import * as P from "../scripts/lib/enveloppe-pq.mjs";
import * as E from "./fixtures/inscription/reseau-essai.mjs";
import * as O from "./fixtures/inscription/outils.mjs";
import { hexVersOctets, sha256, utf8 } from "@noortrace/noyau";

const X = "exploitant operateur-1";
const JOURNAL = "journal-principal";
const JID = "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b";
const LIBELLE = "noortrace/essai/inscription/graine-pq/";
const hex = (o) => Buffer.from(o).toString("hex");
const hex0x = (o) => "0x" + hex(o);

/**
 * Point JSON-RPC devant `cible` qui prend un bloc de retard sur le nonce après chaque liaison au registre
 * post-quantique : de la soumission d'un appel au registre natif jusqu'à la soumission suivante, il rend pour
 * eth_getTransactionCount le nonce d'avant le bloc de la liaison.
 */
async function pointEnRetard(cible) {
  const etat = { retards: 0, enRetard: false };
  const serveur = http.createServer(async (req, res) => {
    let corps = "";
    for await (const b of req) corps += b;
    const requete = JSON.parse(corps);
    if (requete.method === "eth_sendRawTransaction") {
      const enveloppe = R.lireEnveloppePq(hexVersOctets(requete.params[0]));
      etat.enRetard = enveloppe !== null && R.lireTransaction("0x" + Buffer.from(enveloppe.interieure).toString("hex")).to === R.REGISTRE_PQ;
    }
    const reponse = await (await fetch(cible, { method: "POST", headers: { "content-type": "application/json" }, body: corps })).json();
    if (etat.enRetard && requete.method === "eth_getTransactionCount" && typeof reponse.result === "string" && BigInt(reponse.result) > 0n) {
      reponse.result = "0x" + (BigInt(reponse.result) - 1n).toString(16);
      etat.retards++;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(reponse));
  });
  await new Promise((r) => serveur.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${serveur.address().port}`, get retards() { return etat.retards; }, fermer: () => new Promise((r) => { serveur.closeAllConnections?.(); serveur.close(r); }) };
}

describe("inscription sur une chaîne à double signature exigée : agent et outil de référence, pas 1 à 6 (CT-4 EX-8.15)", function () {
  this.timeout(900000);
  let reseau;
  let pont;
  let dir;
  let manifeste;
  let a;
  let graines;
  let p;

  const cleFichier = (nom) => {
    const k = crypto.createHash("sha256").update(`noortrace/essai/inscription-pq/chaine/${nom}`).digest();
    const f = path.join(dir, `${nom}.cle`);
    fs.writeFileSync(f, k.toString("hex"), { mode: 0o600 });
    return { reference: `fichier:${f}`, adresse: new SignataireChaineFichier(new Uint8Array(k)).adresse(), secret: k.toString("hex") };
  };
  const cote = (slug, { avecLiaison = true } = {}) => {
    const chaine = cleFichier(slug);
    const ed = O.cleEd25519(slug);
    const doc = O.documentCle({ keyId: `rec-${slug}-1`, journalId: JID, chainKey: chaine.adresse, publique: ed.publique });
    // noorchain 2.1 depuis le 2026-12-28 : la fiche porte la liaison post-quantique de la clé de chaîne, que l'exploitant relaie avant de la financer.
    if (avecLiaison) doc.chain_key_pq_binding = P.appelLiaison({ evmChainId: E.EVM_ESSAI, adresse: chaine.adresse, clePrivee: "0x" + chaine.secret, graine: graineDe(chaine.adresse) }).data;
    const fDoc = path.join(dir, `${slug}-cle.json`);
    fs.writeFileSync(fDoc, JSON.stringify(doc));
    return { slug, chaine, doc, fDoc, dossier: path.join(dir, `${slug}.json`), captures: path.join(dir, `${slug}-captures`) };
  };
  const C = () => ["--instance", manifeste, "--rpc", pont.url];
  const outil = async (args) => {
    const r = await O.outilReference([...args, ...C()], { env: { NOORTRACE_GRAINES_PQ: graines } });
    expect(r.sortie, `sortie de l'outil de référence (${args[0]}) : ${r.err}`).to.be.an("object");
    return r.sortie;
  };
  const agent = async (travail) => (await a.executer(X, travail)).sortie;
  const memeForme = (sa, sb) => expect(O.formeSortie(sa)).to.deep.equal(O.formeSortie(sb));
  const graineDe = (adresse) => sha256(utf8(`${LIBELLE}${adresse.toLowerCase()}`));
  const lieeA = (adresse) => {
    const cle = pont.pq.cles.get(adresse.toLowerCase());
    return cle !== undefined && hex(cle) === hex(R.clePubliquePq(graineDe(adresse)));
  };

  before(async function () {
    dir = O.repertoireTemporaire();
    reseau = await E.demarrerReseau();
    pont = await E.ouvrirPont(reseau.provider, { noorcore: true });
    pont.pq = { exige: true, cles: new Map() };
    manifeste = E.ecrireManifesteEssai(path.join(dir, "instance"), reseau);
    graines = path.join(dir, "graines-pq.json");
    fs.writeFileSync(graines, JSON.stringify({ version: 0, seeds: {}, development_label: LIBELLE }), { mode: 0o600 });
    a = await O.demarrerAgentEssai({ manifeste, rpc: pont.url, delai_s: 3, clesRepertoire: dir, env: { NOORTRACE_GRAINES_PQ: graines } });
    p = { A: cote("pq-a"), B: cote("pq-b") };
  });

  after(async function () {
    await a?.arreter();
    await pont?.fermer();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
    if (a?.base) fs.rmSync(a.base, { recursive: true, force: true });
  });

  it("le pont en mode exigé refuse une transaction nue et l'enveloppe d'un compte non lié qui n'est pas sa propre liaison", async function () {
    const k = new SignataireChaineFichier(sha256(utf8("noortrace/essai/inscription-pq/compte-nu")));
    const signee = await R.signerTransaction(R.construireTransaction({ chain_id: E.EVM_ESSAI, nonce: 0n, max_priority_fee_per_gas: 1n, max_fee_per_gas: 1n, gas_limit: 3000000, to: O.compteHardhat(5).adresse, value: 0n, data: "0x" }), k);
    const envoyer = async (octets) => (await (await fetch(pont.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: [octets] }) })).json()).error?.message;
    expect(await envoyer(signee.raw_transaction)).to.equal("post-quantum envelope required");
    expect(await envoyer(P.envelopperTransaction(signee.raw_transaction, graineDe(k.adresse())))).to.match(/first transaction must be its bind call/);
    pont.soumis.length = 0;
  });

  it("pas 1 à 5 : mêmes sorties de l'agent et de l'outil, réussies ; l'exploitant est lié au registre post-quantique, il relaie la liaison de la clé de chaîne de la fiche avant de la financer ; chaque transaction soumise est sous enveloppe 0x4E", async function () {
    const approbateurs = [1, 2, 3].map((i) => O.compteHardhat(i).adresse);
    const admin = O.compteHardhat(4).adresse;
    const sa1 = await agent({ commande: "inscrire-client-preparer", slug: p.A.slug, parametres: { org: p.A.slug, journaux: [JOURNAL], approbateurs, seuil: 2, admin_jeu: admin, cles_enregistreur: [p.A.doc] } });
    const sb1 = await outil(["inscrire-client", "--preparer", "--org", p.B.slug, "--journal", JOURNAL, "--seuil", "2", "--approbateurs", approbateurs.join(","), "--admin-jeu", admin, "--cle-enregistreur", p.B.fDoc, "--tresorerie", "hardhat:0", "--sortie", p.B.dossier]);
    memeForme(sa1, sb1);
    expect(sa1.result, JSON.stringify(sa1)).to.equal("reussi");

    const d = JSON.parse(fs.readFileSync(a.client(p.A.slug).dossier, "utf8"));
    const f = await a.confirmerFiche(X, p.A.slug);
    expect(f.reponse.accepte, JSON.stringify(f.reponse)).to.equal(true);
    const piece = path.join(dir, "piece.txt");
    fs.writeFileSync(piece, "Confirmation hors bande : courrier signé du client.\n");
    const c = await a.confirmation(X, { operation: "approvisionnement", objet: { org_id: d.organisation.org_id, cle_chaine: p.A.chaine.adresse }, personne_client: "Responsable de l'essai", canal: "appel téléphonique au numéro du contrat", instant: "2026-11-11T10:00:00.000Z", piece_sha256: "0x" + crypto.createHash("sha256").update(fs.readFileSync(piece)).digest("hex") });
    expect(c.accepte, JSON.stringify(c)).to.equal(true);

    const sa2 = await agent({ commande: "inscrire-client", slug: p.A.slug, parametres: {} });
    expect(sa2.result, JSON.stringify(sa2)).to.equal("reussi");
    expect(lieeA(O.compteHardhat(0).adresse), "exploitant lié par l'agent").to.equal(true);
    // Clé de chaîne du client de l'agent : sans solde avant la liaison relayée (elle n'a donc pas pu se lier elle-même), liée et financée après.
    expect(lieeA(p.A.chaine.adresse), "clé de chaîne du client de l'agent liée par le relais de l'exploitant").to.equal(true);
    // L'outil passe par trois points : le pont, et deux points qui ont un bloc de retard sur le nonce. Après le reçu de
    // la liaison relayée, la valeur recoupée de eth_getTransactionCount est le nonce qu'elle vient de consommer : le
    // versement doit partir au nonce de la liaison + 1 (plancher d'EX-8.14 ; la liaison n'écrit aucun envoi).
    const retardes = await Promise.all([0, 1].map(() => pointEnRetard(pont.url)));
    const avantOutil = pont.soumis.length;
    let sb2;
    try {
      const r = await O.outilReference(["inscrire-client", "--dossier", p.B.dossier, "--exploitant", "hardhat:0", "--captures", p.B.captures, "--delai", "3", "--instance", manifeste, "--rpc", [pont.url, ...retardes.map((x) => x.url)].join(",")], { env: { NOORTRACE_GRAINES_PQ: graines } });
      expect(r.sortie, `sortie de l'outil de référence (inscrire-client) : ${r.err}`).to.be.an("object");
      sb2 = r.sortie;
    } finally {
      for (const x of retardes) await x.fermer();
    }
    expect(sb2.result, JSON.stringify(sb2)).to.equal("reussi");
    expect(retardes.every((x) => x.retards > 0), "les points en retard ont rendu un nonce déjà consommé").to.equal(true);
    expect(lieeA(p.B.chaine.adresse), "clé de chaîne du client de l'outil liée par le relais de l'exploitant").to.equal(true);
    // La liaison relayée est une transaction de l'exploitant vers le registre natif, soumise avant le versement.
    const versRegistre = pont.soumis.slice(avantOutil).map((x) => R.lireTransaction(hex0x(R.lireEnveloppePq(hexVersOctets(x)).interieure))).filter((t) => t.to === R.REGISTRE_PQ);
    expect(new Set(versRegistre.map((t) => hex0x(t.hash))).size).to.equal(1);
    expect(versRegistre[0].from).to.equal(O.compteHardhat(0).adresse.toLowerCase());
    memeForme(sa2, sb2);
    expect(JSON.parse(fs.readFileSync(a.client(p.A.slug).dossier, "utf8")).steps.slice(0, 4).map((s) => s.state)).to.deep.equal(["capturee", "capturee", "faite", "capturee"]);
    expect(JSON.parse(fs.readFileSync(p.B.dossier, "utf8")).steps.slice(0, 4).map((s) => s.state)).to.deep.equal(["capturee", "capturee", "faite", "capturee"]);
    expect(pont.soumis.length).to.be.greaterThan(6);
    expect(pont.soumis.every((s) => s.startsWith("0x4e")), "aucune transaction nue soumise").to.equal(true);
  });

  it("pas 6 : la clé de chaîne de chaque client, déjà liée par le relais de l'exploitant, inscrit sa clé d'enregistreur sous enveloppe ; mêmes sorties, réussies", async function () {
    const ta = await agent({ commande: "condense-inscription", slug: p.A.slug, parametres: { key_id: `rec-${p.A.slug}-1` } });
    const fb = path.join(dir, "demande-b.json");
    const sbc = await outil(["condense", "inscription", "--dossier", p.B.dossier, "--key-id", `rec-${p.B.slug}-1`, "--sortie", fb]);
    memeForme(ta, sbc);
    expect(ta.result, JSON.stringify(ta)).to.equal("reussi");
    const demA = O.signerDemande(JSON.parse(fs.readFileSync(ta.outputs.demande, "utf8")), [1, 2]);
    const demB = O.signerDemande(JSON.parse(fs.readFileSync(fb, "utf8")), [1, 2]);
    const avant = pont.soumis.length;
    const sa = await agent({ commande: "inscrire-cle", slug: p.A.slug, parametres: { demande: demA, cle_chaine: p.A.chaine.reference } });
    const fbs = path.join(dir, "demande-b-signee.json");
    fs.writeFileSync(fbs, JSON.stringify(demB));
    const sb = await outil(["inscrire-cle", "--demande", fbs, "--cle-chaine", p.B.chaine.reference, "--dossier", p.B.dossier, "--captures", p.B.captures, "--delai", "3"]);
    memeForme(sa, sb);
    expect(sa.result, JSON.stringify(sa)).to.equal("reussi");
    expect(lieeA(p.A.chaine.adresse), "clé de chaîne du client de l'agent liée").to.equal(true);
    expect(lieeA(p.B.chaine.adresse), "clé de chaîne du client de l'outil liée").to.equal(true);
    // Une transaction par côté, l'inscription : la clé de chaîne est déjà liée, l'exploitant ayant relayé sa liaison avant de la financer.
    expect(pont.soumis.slice(avant).length).to.equal(2);
    expect(pont.soumis.every((s) => s.startsWith("0x4e"))).to.equal(true);
  });

  it("noorchain 2.1 depuis le 2026-12-28, aucun versement vers un compte sans clé post-quantique inscrite : une fiche sans chain_key_pq_binding, le nœud refuse le versement (transaction_refusee) ; une fiche dont la liaison est celle d'une autre clé de chaîne, arrêt cle_invalide avant tout versement ; mêmes issues de l'agent et de l'outil, la clé de chaîne reste sans solde et sans clé inscrite", async function () {
    const approbateurs = [1, 2, 3].map((i) => O.compteHardhat(i).adresse);
    const admin = O.compteHardhat(4).adresse;
    const solde = async (adresse) => BigInt((await (await fetch(pont.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBalance", params: [adresse, "latest"] }) })).json()).result);
    const parAgent = async (c) => {
      const s1 = await agent({ commande: "inscrire-client-preparer", slug: c.slug, parametres: { org: c.slug, journaux: [JOURNAL], approbateurs, seuil: 2, admin_jeu: admin, cles_enregistreur: [c.doc] } });
      expect(s1.result, JSON.stringify(s1)).to.equal("reussi");
      const d = JSON.parse(fs.readFileSync(a.client(c.slug).dossier, "utf8"));
      expect((await a.confirmerFiche(X, c.slug)).reponse.accepte).to.equal(true);
      const conf = await a.confirmation(X, { operation: "approvisionnement", objet: { org_id: d.organisation.org_id, cle_chaine: c.chaine.adresse }, personne_client: "Responsable de l'essai", canal: "appel téléphonique au numéro du contrat", instant: "2026-11-11T10:00:00.000Z", piece_sha256: "0x" + "33".repeat(32) });
      expect(conf.accepte, JSON.stringify(conf)).to.equal(true);
      return agent({ commande: "inscrire-client", slug: c.slug, parametres: {} });
    };
    const parOutil = async (c) => {
      const s1 = await outil(["inscrire-client", "--preparer", "--org", c.slug, "--journal", JOURNAL, "--seuil", "2", "--approbateurs", approbateurs.join(","), "--admin-jeu", admin, "--cle-enregistreur", c.fDoc, "--tresorerie", "hardhat:0", "--sortie", c.dossier]);
      expect(s1.result, JSON.stringify(s1)).to.equal("reussi");
      return outil(["inscrire-client", "--dossier", c.dossier, "--exploitant", "hardhat:0", "--captures", c.captures, "--delai", "3"]);
    };
    // Fiche sans liaison : rien n'est relayé, et le nœud refuse le versement.
    const sans = { A: cote("pq-e", { avecLiaison: false }), B: cote("pq-f", { avecLiaison: false }) };
    for (const [c, s] of [[sans.A, await parAgent(sans.A)], [sans.B, await parOutil(sans.B)]]) {
      expect([s.result, s.error?.code], JSON.stringify(s)).to.deep.equal(["refuse", "transaction_refusee"]);
      expect(s.error.message).to.match(/recipient has no post-quantum key in the registry/);
      expect(pont.pq.cles.has(c.chaine.adresse.toLowerCase()), "aucune clé inscrite").to.equal(false);
      expect(await solde(c.chaine.adresse), "aucun versement").to.equal(0n);
    }
    // Fiche dont la liaison est celle d'une autre clé de chaîne : refusée hors ligne, avant tout envoi vers le registre natif.
    const autre = cote("pq-autre");
    const fausse = { A: cote("pq-g", { avecLiaison: false }), B: cote("pq-h", { avecLiaison: false }) };
    for (const c of [fausse.A, fausse.B]) {
      c.doc.chain_key_pq_binding = autre.doc.chain_key_pq_binding;
      fs.writeFileSync(c.fDoc, JSON.stringify(c.doc));
    }
    const versRegistre = () => pont.soumis.filter((x) => R.lireTransaction(hex0x(R.lireEnveloppePq(hexVersOctets(x)).interieure)).to === R.REGISTRE_PQ).length;
    const avant = versRegistre();
    for (const [c, s] of [[fausse.A, await parAgent(fausse.A)], [fausse.B, await parOutil(fausse.B)]]) {
      expect([s.result, s.error?.code], JSON.stringify(s)).to.deep.equal(["refuse", "cle_invalide"]);
      expect(s.error.message).to.match(/chain_key_pq_binding.*autre adresse/);
      expect(pont.pq.cles.has(c.chaine.adresse.toLowerCase())).to.equal(false);
      expect(await solde(c.chaine.adresse)).to.equal(0n);
    }
    expect(versRegistre(), "aucune liaison relayée").to.equal(avant);
    expect(pont.pq.cles.has(autre.chaine.adresse.toLowerCase()), "la liaison d'un tiers n'est pas relayée non plus").to.equal(false);
  });

  it("une graine qui n'est pas celle de la clé liée à l'exploitant : arrêt cle_invalide de l'outil et de l'agent, rien n'est soumis", async function () {
    const autres = path.join(dir, "graines-autres.json");
    fs.writeFileSync(autres, JSON.stringify({ version: 0, seeds: { [O.compteHardhat(0).adresse.toLowerCase()]: "11".repeat(32) }, development_label: LIBELLE }), { mode: 0o600 });
    const approbateurs = [1, 2, 3].map((i) => O.compteHardhat(i).adresse);
    const admin = O.compteHardhat(4).adresse;
    const q = { A: cote("pq-c"), B: cote("pq-d") };
    const b = await O.demarrerAgentEssai({ manifeste, rpc: pont.url, delai_s: 3, clesRepertoire: dir, env: { NOORTRACE_GRAINES_PQ: autres } });
    try {
      const avant = pont.soumis.length;
      const prepare = await O.outilReference(["inscrire-client", "--preparer", "--org", q.B.slug, "--journal", JOURNAL, "--seuil", "2", "--approbateurs", approbateurs.join(","), "--admin-jeu", admin, "--cle-enregistreur", q.B.fDoc, "--tresorerie", "hardhat:0", "--sortie", q.B.dossier, ...C()], { env: { NOORTRACE_GRAINES_PQ: autres } });
      expect(prepare.sortie?.result, prepare.err).to.equal("reussi");
      const sb = (await O.outilReference(["inscrire-client", "--dossier", q.B.dossier, "--exploitant", "hardhat:0", "--captures", q.B.captures, "--delai", "3", ...C()], { env: { NOORTRACE_GRAINES_PQ: autres } })).sortie;
      expect([sb.result, sb.error?.code], JSON.stringify(sb)).to.deep.equal(["refuse", "cle_invalide"]);

      const sa1 = (await b.executer(X, { commande: "inscrire-client-preparer", slug: q.A.slug, parametres: { org: q.A.slug, journaux: [JOURNAL], approbateurs, seuil: 2, admin_jeu: admin, cles_enregistreur: [q.A.doc] } })).sortie;
      expect(sa1.result, JSON.stringify(sa1)).to.equal("reussi");
      const d = JSON.parse(fs.readFileSync(b.client(q.A.slug).dossier, "utf8"));
      expect((await b.confirmerFiche(X, q.A.slug)).reponse.accepte).to.equal(true);
      const c = await b.confirmation(X, { operation: "approvisionnement", objet: { org_id: d.organisation.org_id, cle_chaine: q.A.chaine.adresse }, personne_client: "Responsable de l'essai", canal: "appel téléphonique au numéro du contrat", instant: "2026-11-11T10:00:00.000Z", piece_sha256: "0x" + "22".repeat(32) });
      expect(c.accepte, JSON.stringify(c)).to.equal(true);
      const sa = (await b.executer(X, { commande: "inscrire-client", slug: q.A.slug, parametres: {} })).sortie;
      expect([sa.result, sa.error?.code], JSON.stringify(sa)).to.deep.equal(["refuse", "cle_invalide"]);
      expect(pont.soumis.length, "rien n'est soumis").to.equal(avant);
    } finally {
      await b.arreter();
      fs.rmSync(b.base, { recursive: true, force: true });
    }
  });
});

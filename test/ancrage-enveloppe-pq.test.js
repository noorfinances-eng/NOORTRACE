// Seconde signature des transactions (noorchain 2.1, lot E5) : enveloppe
// 0x4E et liaison au registre NOORPQREG, module
// paquets/ancrage/src/registre/enveloppe-pq.mjs. Les formats sont recalculés
// à part avec ethers (RLP, keccak256, ABI) et ML-DSA-65 de @noble/post-quantum ;
// l'acceptation par un nœud réel se joue sur le réseau de développement
// (chain/docker/README.md), pas ici.

import { expect } from "chai";
import { createHash } from "node:crypto";
import { ethers } from "ethers";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as R from "../paquets/ancrage/src/registre/index.mjs";

const hex = (o) => ethers.hexlify(o);
const GRAINE = createHash("sha256").update("noortrace/essai/enveloppe-pq/graine").digest();
// Compte Hardhat 2 de la mnémonique publique de test : clé de TEST.
const CLE = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const EVM = 2124;

async function transactionSignee(signataire, nonce = 7n) {
  const tx = R.construireTransaction({ chain_id: BigInt(EVM), nonce, max_priority_fee_per_gas: 1n, max_fee_per_gas: 1n, gas_limit: 3000000n, to: signataire.adresse(), value: 1n, data: new Uint8Array(0) });
  return R.signerTransaction(tx, signataire);
}

describe("Composant d'ancrage : seconde signature des transactions sur noorchain 2.1 (enveloppe 0x4E, registre NOORPQREG)", function () {
  const signataire = R.SignataireChaineFichier.depuisOctets(CLE);

  it("clePubliquePq : clé ML-DSA-65 de 1952 octets, celle de ML-DSA.KeyGen sur la graine ; une graine qui n'a pas 32 octets est refusée", function () {
    const cle = R.clePubliquePq(GRAINE);
    expect(cle.length).to.equal(R.TAILLE_CLE_PQ).and.to.equal(1952);
    expect(hex(cle)).to.equal(hex(ml_dsa65.keygen(new Uint8Array(GRAINE)).publicKey));
    expect(hex(R.clePubliquePq(`0x${GRAINE.toString("hex")}`))).to.equal(hex(cle));
    expect(() => R.clePubliquePq(new Uint8Array(31))).to.throw(/32 octets/);
  });

  it("envelopperTransactionPq : 0x4E ‖ RLP([transaction signée, signature de 3309 octets]) ; la signature vérifie le keccak256 de la transaction signée sous le contexte « noor/v1/pqtx », pas sans contexte ni pour une autre transaction ; le hachage de la transaction intérieure est inchangé", async function () {
    const s = await transactionSignee(signataire);
    const enveloppe = R.envelopperTransactionPq(s.octets, GRAINE);
    expect(enveloppe[0]).to.equal(0x4e);
    const [interieure, signature] = ethers.decodeRlp(hex(enveloppe.subarray(1)));
    expect(interieure).to.equal(s.raw_transaction);
    expect(ethers.getBytes(signature).length).to.equal(3309);
    expect(hex(enveloppe)).to.equal(ethers.concat(["0x4e", ethers.encodeRlp([s.raw_transaction, signature])]));
    const cle = ml_dsa65.keygen(new Uint8Array(GRAINE)).publicKey;
    const condense = ethers.getBytes(ethers.keccak256(s.raw_transaction));
    expect(ethers.keccak256(interieure)).to.equal(s.transaction_hash);
    expect(ml_dsa65.verify(ethers.getBytes(signature), condense, cle, { context: new TextEncoder().encode("noor/v1/pqtx") })).to.equal(true);
    expect(ml_dsa65.verify(ethers.getBytes(signature), condense, cle)).to.equal(false);
    expect(R.verifierEnveloppePq(cle, s.octets, ethers.getBytes(signature))).to.equal(true);
    const autre = await transactionSignee(signataire, 8n);
    expect(R.verifierEnveloppePq(cle, autre.octets, ethers.getBytes(signature))).to.equal(false);
    expect(R.verifierEnveloppePq(R.clePubliquePq(new Uint8Array(32).fill(9)), s.octets, ethers.getBytes(signature))).to.equal(false);
    expect(() => R.envelopperTransactionPq(enveloppe, GRAINE)).to.throw(/déjà enveloppée/);
  });

  it("lireEnveloppePq : rend la transaction intérieure et la signature d'une enveloppe, une transaction nue telle quelle, et null pour une enveloppe tronquée, à trois champs, à signature de mauvaise taille ou qui enveloppe une enveloppe", async function () {
    const s = await transactionSignee(signataire);
    const enveloppe = R.envelopperTransactionPq(s.octets, GRAINE);
    const lue = R.lireEnveloppePq(enveloppe);
    expect([lue.enveloppee, hex(lue.interieure), lue.signature.length]).to.deep.equal([true, s.raw_transaction, 3309]);
    const nue = R.lireEnveloppePq(s.octets);
    expect([nue.enveloppee, hex(nue.interieure), nue.signature]).to.deep.equal([false, s.raw_transaction, null]);
    expect(R.lireEnveloppePq(hex(enveloppe)).enveloppee).to.equal(true);
    expect(R.lireEnveloppePq(enveloppe.subarray(0, enveloppe.length - 1))).to.equal(null);
    const sig = hex(lue.signature);
    const forme = (champs) => ethers.getBytes(ethers.concat(["0x4e", ethers.encodeRlp(champs)]));
    expect(R.lireEnveloppePq(forme([s.raw_transaction, sig, "0x01"]))).to.equal(null);
    expect(R.lireEnveloppePq(forme([s.raw_transaction, sig.slice(0, -2)]))).to.equal(null);
    expect(R.lireEnveloppePq(forme([hex(enveloppe), sig]))).to.equal(null);
    expect(R.lireEnveloppePq(forme([[s.raw_transaction], sig]))).to.equal(null);
  });

  it("condenseLiaisonPq : keccak256(« NOORCHAIN pq bind v1 » ‖ chainId sur 8 octets ‖ adresse ‖ keccak256(clé publique)), recalculé à part ; il change avec la chaîne, l'adresse et la clé", function () {
    const cle = R.clePubliquePq(GRAINE);
    const attendu = ethers.keccak256(ethers.concat([ethers.toUtf8Bytes("NOORCHAIN pq bind v1"), ethers.zeroPadValue(ethers.toBeHex(EVM), 8), signataire.adresse(), ethers.keccak256(cle)]));
    expect(hex(R.condenseLiaisonPq(EVM, signataire.adresse(), cle))).to.equal(attendu);
    expect(hex(R.condenseLiaisonPq(EVM + 1, signataire.adresse(), cle))).to.not.equal(attendu);
    expect(hex(R.condenseLiaisonPq(EVM, "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", cle))).to.not.equal(attendu);
    expect(hex(R.condenseLiaisonPq(EVM, signataire.adresse(), R.clePubliquePq(new Uint8Array(32).fill(9))))).to.not.equal(attendu);
    expect(() => R.condenseLiaisonPq(EVM, signataire.adresse(), new Uint8Array(1951))).to.throw(/1952 octets/);
  });

  it("appelLiaisonPq : données de bind(address,bytes,bytes,bytes) au registre 0x…4e4f4f525051524547, égales à l'encodage ABI d'ethers ; la signature secp256k1 recouvre l'adresse sur le condensé sous le préfixe EIP-191, la signature ML-DSA-65 vérifie le condensé sans contexte", async function () {
    const l = await R.appelLiaisonPq({ evmChainId: EVM, signataire, graine: GRAINE });
    expect(l.to).to.equal("0x00000000000000000000004e4f4f525051524547");
    const abi = new ethers.Interface(["function bind(address who, bytes pqPub, bytes secpSig, bytes pqSig)"]);
    const [who, pqPub, secpSig, pqSig] = abi.decodeFunctionData("bind", hex(l.data));
    expect(who.toLowerCase()).to.equal(signataire.adresse());
    expect(pqPub).to.equal(l.cle_publique).and.to.equal(hex(R.clePubliquePq(GRAINE)));
    expect(hex(l.data)).to.equal(abi.encodeFunctionData("bind", [who, pqPub, secpSig, pqSig]));
    expect(l.condense).to.equal(hex(R.condenseLiaisonPq(EVM, signataire.adresse(), ethers.getBytes(pqPub))));
    expect(ethers.verifyMessage(ethers.getBytes(l.condense), secpSig).toLowerCase()).to.equal(signataire.adresse());
    expect(ethers.getBytes(pqSig).length).to.equal(3309);
    expect(ml_dsa65.verify(ethers.getBytes(pqSig), ethers.getBytes(l.condense), ethers.getBytes(pqPub))).to.equal(true);
    expect(ml_dsa65.verify(ethers.getBytes(pqSig), ethers.getBytes(l.condense), ethers.getBytes(pqPub), { context: new TextEncoder().encode("noor/v1/pqtx") })).to.equal(false);
  });
});

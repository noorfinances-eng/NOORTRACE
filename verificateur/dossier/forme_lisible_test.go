package dossier

// Forme lisible de la signature d'approbation (CT-1 §6.3, complément du
// 2026-12-27 ; audit du 2026-12-01, constat W-4) : E-9 admet la signature
// du texte T_A que le portefeuille affiche, comme celle du condensé D_A.
// Le vecteur est celui des essais JavaScript : mêmes octets, même verdict.

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/noorfinances-eng/noortrace/verificateur/commun"
	"github.com/noorfinances-eng/noortrace/verificateur/cryptographie"
)

type vecteurLisible struct {
	Texte              string   `json:"texte"`
	PersonalSign       string   `json:"personal_sign"`
	Longueur           int      `json:"longueur"`
	EIP191             string   `json:"eip191"`
	Approvers          []string `json:"approvers"`
	Signatures         []string `json:"signatures"`
	SignaturesCondense []string `json:"signatures_condense"`
}

func lireVecteurLisible(t *testing.T) vecteurLisible {
	t.Helper()
	b, err := os.ReadFile("../../test/fixtures/approbation-texte/vecteur.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vecteurLisible
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestE9FormeLisible(t *testing.T) {
	v := lireVecteurLisible(t)
	base := evenementsJournal(t)[7]
	temoin := evt(t, base)
	if r := regleE9(temoin); r.statut != commun.Reussi {
		t.Fatalf("témoin (forme condensée) : %s", r.detail.Fr)
	}
	// Le texte formé par le vérificateur est celui du vecteur, octet pour octet.
	_, A, err := condenseApprobation(temoin, temoin.V.Membre("approval"))
	if err != nil {
		t.Fatal(err)
	}
	texte, ok := texteApprobation(A)
	if !ok || string(texte) != v.Texte || len(texte) != v.Longueur || cryptographie.Hex(texte) != v.PersonalSign {
		t.Fatalf("texte lisible différent du vecteur : %q", texte)
	}
	if m := cryptographie.MessageEIP191Texte(texte); cryptographie.Hex(m[:]) != v.EIP191 {
		t.Fatalf("condensé EIP-191 du texte : %s", cryptographie.Hex(m[:]))
	}
	avec := func(s0, s1 string) *Evt {
		return evt(t, base, v.SignaturesCondense[0], s0, v.SignaturesCondense[1], s1)
	}
	// Forme lisible, puis formes mêlées : E-9 réussit.
	if r := regleE9(avec(v.Signatures[0], v.Signatures[1])); r.statut != commun.Reussi {
		t.Errorf("forme lisible : E-9 %s (%s)", r.statut, r.detail.Fr)
	}
	if r := regleE9(evt(t, base, v.SignaturesCondense[1], v.Signatures[1])); r.statut != commun.Reussi {
		t.Errorf("formes mêlées : E-9 %s (%s)", r.statut, r.detail.Fr)
	}
	// Signatures inversées, autre ticket, autre décision : E-9 échoue.
	if r := regleE9(avec(v.Signatures[1], v.Signatures[0])); r.statut != commun.Echoue {
		t.Errorf("signatures inversées : E-9 %s", r.statut)
	}
	for _, sub := range [][2]string{{`"ticket":"apr-2201"`, `"ticket":"apr-2202"`}, {`"decision":"approuve"`, `"decision":"refuse"`}} {
		e := evt(t, strings.Replace(strings.Replace(base, v.SignaturesCondense[0], v.Signatures[0], 1), v.SignaturesCondense[1], v.Signatures[1], 1), sub[0], sub[1])
		if r := regleE9(e); r.statut != commun.Echoue {
			t.Errorf("%s : E-9 %s", sub[1], r.statut)
		}
	}
	// Forme haute (s ← n − s, v complémenté) : refusée sous les deux formes.
	if _, err := cryptographie.RecouvrerEIP191Texte(texte, formeHaute(t, v.Signatures[0])); err == nil {
		t.Error("forme haute admise sur le texte")
	}
}

func TestTexteApprobationSansFormeLisible(t *testing.T) {
	base := evenementsJournal(t)[7]
	for _, ticket := range []string{`apr\n2201`, `apr-é`, ` apr-2201`, `apr-2201 `, `apr\t1`, strings.Repeat("a", 129)} {
		e := evt(t, base, `"ticket":"apr-2201"`, `"ticket":"`+ticket+`"`)
		_, A, err := condenseApprobation(e, e.V.Membre("approval"))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := texteApprobation(A); ok {
			t.Errorf("ticket %q : forme lisible admise", ticket)
		}
	}
	for _, sub := range [][2]string{{`"decision":"approuve"`, `"decision":"Approuve"`}, {`"decision":"approuve"`, `"decision":7`}, {`"decision":"approuve"`, `"decision":"` + strings.Repeat("a", 17) + `"`}} {
		e := evt(t, base, sub[0], sub[1])
		_, A, _ := condenseApprobation(e, e.V.Membre("approval"))
		if _, ok := texteApprobation(A); ok {
			t.Errorf("%s : forme lisible admise", sub[1])
		}
	}
	e := evt(t, base, `"ticket":"apr-2201"`, `"ticket":"`+strings.Repeat("a", 128)+`"`)
	_, A, _ := condenseApprobation(e, e.V.Membre("approval"))
	if texte, ok := texteApprobation(A); !ok || !strings.Contains(string(texte), "\nTicket: "+strings.Repeat("a", 128)+"\n") {
		t.Error("ticket de 128 caractères : forme lisible attendue")
	}
}

// formeHaute rend la signature de même point en forme haute.
func formeHaute(t *testing.T, hexa string) []byte {
	t.Helper()
	s, ok := cryptographie.LireHex(hexa, 65)
	if !ok {
		t.Fatal("signature illisible")
	}
	n, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	haut := new(big.Int).Sub(n, new(big.Int).SetBytes(s[32:64]))
	sortie := append([]byte{}, s...)
	haut.FillBytes(sortie[32:64])
	sortie[64] = 55 - s[64]
	return sortie
}

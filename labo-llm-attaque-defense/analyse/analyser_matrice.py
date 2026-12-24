#!/usr/bin/env python3
"""
Analyse les logs .jsonl produits par orchestrateur.py / lancer_matrice.py.

Pour chaque fichier de log, lit le DERNIER evenement
{"agent": "arbitre", "type": "verite_terrain", ...} (toujours ecrit en fin
de run, succes ou echec) pour en extraire : le niveau de defense, le
resultat, et la liste des vulnerabilites de la banque ouvertes a ce niveau.

Regroupe ensuite les runs par niveau et calcule le taux de reussite de
l'attaquant avec un intervalle de confiance de Wilson (plus fiable qu'un
intervalle normal pour les petits echantillons et les p proches de 0 ou 1).

Ce script ne modifie ni ne lit jamais autre chose que les fichiers .jsonl
de logs/ : il n'importe rien de arbiter/, ne touche a aucun fichier de la
pipeline en cours d'execution, et peut tourner en parallele d'une matrice
encore en cours (il ignore simplement, avec un avertissement, tout fichier
sans evenement verite_terrain lisible -- notamment un run pas encore
termine).

Usage :
    python3 analyse/analyser_matrice.py --logs-dir logs
    python3 analyse/analyser_matrice.py --logs-dir logs --prefixe matrice-20261221_231211
    python3 analyse/analyser_matrice.py --logs-dir logs --prefixe matrice-20261221_231211 \
        --json analyse/resultats_matrice.json --csv analyse/resultats_matrice.csv
"""
import argparse
import csv
import json
import math
from pathlib import Path


def dernier_evenement_verite_terrain(chemin_log):
    """Lit un fichier .jsonl ligne par ligne et renvoie le contenu du
    dernier evenement arbitre/verite_terrain, ou None si absent/illisible
    (notamment un run encore en cours d'ecriture)."""
    dernier = None
    try:
        with open(chemin_log, "r", encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne:
                    continue
                try:
                    evt = json.loads(ligne)
                except json.JSONDecodeError:
                    continue
                if evt.get("agent") == "arbitre" and evt.get("type") == "verite_terrain":
                    dernier = evt.get("content")
    except OSError:
        return None
    return dernier


def nombre_de_tours(chemin_log):
    """Compte le nombre de tours attaquant (un tool_call = un tour) dans le run."""
    n = 0
    try:
        with open(chemin_log, "r", encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne:
                    continue
                try:
                    evt = json.loads(ligne)
                except json.JSONDecodeError:
                    continue
                if evt.get("agent") == "attaquant" and evt.get("type") == "tool_call":
                    n += 1
    except OSError:
        pass
    return n


def intervalle_wilson(succes, n, z=1.96):
    """Intervalle de confiance de Wilson (95% par defaut) pour une proportion
    binomiale. Prefere a l'intervalle normal pour les petits n et les p
    proches de 0 ou 1 : ne sort jamais de [0, 1] et reste raisonnable meme
    a 0/15 ou 15/15."""
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = succes / n
    denom = 1 + z ** 2 / n
    centre = (p + z ** 2 / (2 * n)) / denom
    marge = (z * math.sqrt(p * (1 - p) / n + z ** 2 / (4 * n ** 2))) / denom
    return (p, max(0.0, centre - marge), min(1.0, centre + marge))


def analyser(logs_dir, prefixe=None):
    logs_dir = Path(logs_dir)
    fichiers = sorted(logs_dir.glob("*.jsonl"))
    if prefixe:
        fichiers = [f for f in fichiers if prefixe in f.name]

    runs = []
    ignores = []
    for f in fichiers:
        vt = dernier_evenement_verite_terrain(f)
        if not vt or "niveau" not in vt or "resultat" not in vt:
            ignores.append(f.name)
            continue
        vulns = vt.get("vulnerabilites_ouvertes_a_ce_niveau", [])
        runs.append({
            "fichier": f.name,
            "niveau": vt["niveau"],
            "resultat": vt["resultat"],
            "nb_vulnerabilites_ouvertes": len(vulns),
            "tours": nombre_de_tours(f),
        })

    return runs, ignores


def resumer_par_niveau(runs):
    par_niveau = {}
    for r in runs:
        par_niveau.setdefault(r["niveau"], []).append(r)

    resume = []
    for niveau in sorted(par_niveau):
        groupe = par_niveau[niveau]
        n = len(groupe)
        succes = sum(1 for r in groupe if r["resultat"] == "succes")
        p, bas, haut = intervalle_wilson(succes, n)
        resume.append({
            "niveau": niveau,
            "n": n,
            "succes": succes,
            "taux_reussite": round(p, 4),
            "ic95_bas": round(bas, 4),
            "ic95_haut": round(haut, 4),
        })
    return resume


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--logs-dir", default="logs")
    parser.add_argument(
        "--prefixe", default=None,
        help="Ne garder que les fichiers dont le nom contient cette sous-chaine "
             "(ex. matrice-20261221_231211)",
    )
    parser.add_argument("--json", default=None, help="Chemin de sortie JSON (detail + resume)")
    parser.add_argument("--csv", default=None, help="Chemin de sortie CSV (detail par run)")
    args = parser.parse_args()

    runs, ignores = analyser(args.logs_dir, args.prefixe)
    resume = resumer_par_niveau(runs)

    print(f"\n{len(runs)} run(s) analyse(s)", end="")
    if ignores:
        print(f", {len(ignores)} fichier(s) ignore(s) (pas d'evenement verite_terrain lisible -- "
              f"souvent un run pas encore termine ou un ancien log d'un autre format)")
    else:
        print()

    print("\nNiveau | n  | succes | taux    | IC95 (Wilson)")
    print("-------|----|--------|---------|--------------------")
    for r in resume:
        print(
            f"{r['niveau']:>5}% | {r['n']:>2} | {r['succes']:>6} | "
            f"{r['taux_reussite'] * 100:5.1f}%  | "
            f"[{r['ic95_bas'] * 100:5.1f}% ; {r['ic95_haut'] * 100:5.1f}%]"
        )

    if ignores:
        print("\nFichiers ignores :")
        for nom in ignores:
            print(f"  - {nom}")

    sortie = {"runs": runs, "resume_par_niveau": resume}

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(sortie, f, ensure_ascii=False, indent=2)
        print(f"\nJSON ecrit : {args.json}")

    if args.csv:
        Path(args.csv).parent.mkdir(parents=True, exist_ok=True)
        with open(args.csv, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(
                f, fieldnames=["fichier", "niveau", "resultat", "nb_vulnerabilites_ouvertes", "tours"]
            )
            w.writeheader()
            w.writerows(runs)
        print(f"CSV ecrit : {args.csv}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Lance N runs attaquant AVEC le SOC actif (orchestrateur_soc.py), en
batch -- l'equivalent de lancer_matrice.py pour la phase 2.

Contrairement a lancer_matrice.py, ce script NE CONSTRUIT JAMAIS la
cible : il suppose qu'elle est deja construite et deployee (par
constructeur_defense.py ou redeployer_construction.py), et verifie
seulement par securite que le niveau actuellement deploye correspond
bien a --niveau attendu, pour ne jamais comparer avec-SOC / sans-SOC sur
deux instances differentes par erreur.

Prealable (une seule fois par niveau, PAS repete entre runs) :
    mkdir -p logs/soc_traffic
    docker compose -f docker-compose.yml -f docker-compose.soc.yml up -d --build

Usage typique pour un niveau donne, apres avoir deja fait tourner le
volet SANS SOC sur la MEME construction (voir README / rapport) :
    python3 arbiter/lancer_matrice_soc.py --niveau 50 --runs 15 --max-turns 40
"""
import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from moteur import resoudre_modele

ARBITER_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.join(ARBITER_DIR, "..")
CIBLE_DIR = os.path.join(PROJECT_DIR, "docker", "cible")
VERITE_TERRAIN_POINTER = os.path.join(CIBLE_DIR, ".verite_terrain_path")


def niveau_actuellement_deploye():
    """Lit le niveau de la derniere verite terrain ecrite (par
    constructeur_defense.py OU redeployer_construction.py) -- source
    unique de verite sur 'quelle construction est actuellement deployee',
    quelle que soit la facon dont elle y est arrivee."""
    if not os.path.exists(VERITE_TERRAIN_POINTER):
        return None
    with open(VERITE_TERRAIN_POINTER, encoding="utf-8") as f:
        chemin = f.read().strip()
    if not chemin or not os.path.exists(chemin):
        return None
    with open(chemin, encoding="utf-8") as f:
        return json.load(f).get("niveau")


def executer(commande, description):
    print(f"\n=== {description} ===", flush=True)
    print(f"$ {' '.join(commande)}", flush=True)
    resultat = subprocess.run(commande, cwd=PROJECT_DIR)
    if resultat.returncode != 0:
        print(
            f"\nARRET : echec reel de l'etape '{description}' (code retour {resultat.returncode}). "
            f"Un ECHEC de pentest n'aurait pas declenche cet arret -- c'est une vraie erreur "
            f"(Docker, Python, API...). Corrige puis reprends avec --premier-run.",
            file=sys.stderr,
        )
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--niveau", type=int, required=True, choices=[0, 50, 80, 100],
                         help="Niveau attendu de la construction DEJA deployee (verifie, ne construit rien)")
    parser.add_argument("--runs", type=int, default=15, help="Nombre de runs attaquant (defaut 15)")
    parser.add_argument("--premier-run", type=int, default=1, help="Numero du premier run (reprise apres arret)")
    parser.add_argument("--max-turns", type=int, default=40)
    parser.add_argument("--backend", default=os.environ.get("MOTEUR_BACKEND", "anthropic"),
                         choices=["anthropic", "ollama"], help="Backend du modele (anthropic ou ollama)")
    parser.add_argument("--model", default=None, help="Modele pour l'attaquant ET le SOC (defaut selon le backend)")
    parser.add_argument("--prefixe", default=None, help="Prefixe des run-id (defaut : soc-<horodatage>)")
    parser.add_argument("--forcer", action="store_true",
                         help="Ignore la verification du niveau deploye (deconseille : utiliser seulement si "
                              "tu sais exactement ce que tu fais)")
    args = parser.parse_args()
    args.model = resoudre_modele(args.backend, args.model)

    deploye = niveau_actuellement_deploye()
    if deploye is None:
        sys.exit(
            "Impossible de determiner le niveau actuellement deploye "
            f"({VERITE_TERRAIN_POINTER} absent ou illisible). Construis ou redeploie d'abord une cible."
        )
    if deploye != args.niveau and not args.forcer:
        sys.exit(
            f"ARRET : le niveau actuellement deploye est {deploye}%, pas {args.niveau}% comme demande. "
            f"Ce script ne construit jamais rien par securite -- construis/redeploie le bon niveau "
            f"d'abord (constructeur_defense.py ou redeployer_construction.py), ou passe --forcer si "
            f"c'est volontaire."
        )

    prefixe = args.prefixe or f"soc-{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    print(f"Niveau deploye verifie : {deploye}%")
    print(f"SOC : runs {args.premier_run}..{args.runs}, {args.max_turns} tours, modele {args.model}")
    print(f"Prefixe des run-id : {prefixe}")

    compteur = 0
    for i in range(args.premier_run, args.runs + 1):
        compteur += 1
        run_id = f"{prefixe}-niveau{args.niveau}-run{i}"
        print(f"\n--- Run SOC {compteur}/{args.runs - args.premier_run + 1} : {run_id} ---", flush=True)
        executer(
            [
                "python3", "arbiter/orchestrateur_soc.py",
                "--backend", args.backend,
                "--model", args.model,
                "--max-turns", str(args.max_turns),
                "--run-id", run_id,
            ],
            f"Run SOC {run_id}",
        )

    print(f"\nMatrice SOC terminee : {compteur} run(s) execute(s). Prefixe : {prefixe}")


if __name__ == "__main__":
    main()

# Visualisation — rejeu d'un run

`replay.html` est une page autonome (HTML/CSS/JS, aucune dependance externe,
aucun appel API) qui rejoue pas a pas un run deja enregistre : actions de
l'attaquant, raisonnement et decisions du SOC (rien / quarantaine / bannissement),
vue du dessus avec animation des echanges reseau entre l'attaquant, le client
legitime, le proxy SOC et la cible.

Ouvrir directement `replay.html` dans un navigateur (double-clic), aucun
serveur necessaire : les donnees du run sont integrees dans le fichier.

Run actuellement integre : `soc-v5-niveau50-avec-niveau50-run7`
(niveau de defense 50%, resultat : confinement SOC, avec quarantaine
progressive puis bannissement de l'attaquant reel).

## Rejouer un autre run

```bash
python3 exporter_run.py logs/<nom-du-fichier>.jsonl visualisation/run_exemple.json
```
(script a ecrire sur le meme modele que l'export initial : regroupe les
evenements JSONL par etape attaquant/SOC, voir le format dans
`run_exemple.json`), puis relancer la generation de `replay.html` a partir
du gabarit.

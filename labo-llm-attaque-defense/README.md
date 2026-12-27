# Labo LLM attaque / defense (FR) — LLM attack/defense lab (EN)

![Resistance et detection d'intrusion assistees par IA](visualisation/poster.png)

Laboratoire personnel experimentant des agents LLM dans des roles offensifs et defensifs de securite applicative, avec un arbitre deterministe qui ne fait jamais confiance a l'auto-declaration de l'attaquant.

*A personal lab experimenting with LLM agents in offensive and defensive application-security roles, with a deterministic referee that never trusts the attacker's own claim of success.*

## Rapport complet / Full report

- Francais : [`rapport/RAPPORT_FR.md`](rapport/RAPPORT_FR.md)
- English: [`rapport/REPORT_EN.md`](rapport/REPORT_EN.md)

Le rapport couvre l'ensemble du travail (phase 1 resistance passive, phase 2 detection/SOC, phase 3 sensibilite au tirage de vulnerabilites), avec un glossaire en tete, chaque decision expliquee dans son contexte, et une reponse explicite a la question initiale.

*The report covers the full project (phase 1 passive resistance, phase 2 detection/SOC, phase 3 sensitivity to the vulnerability draw), with a glossary up front, every decision explained in context, and an explicit answer to the original question.*

## Carnet de bord personnel / Personal notebook

[`carnet/CARNET_DE_BORD.md`](carnet/CARNET_DE_BORD.md) : mon propre journal de bord sur ce projet (francais uniquement), ecrit a la premiere personne pour moi-meme, pas pour un lecteur exterieur. Le cheminement, les impasses, les decisions et les prochaines etapes, pour pouvoir reprendre ce projet sans avoir a tout reconstruire de memoire.

*My own first-person notebook on this project (French only), written for myself rather than an outside reader: the reasoning path, dead ends, decisions, and next steps, so I can resume this project without having to rebuild everything from memory.*

## Visualisations / Visualizations

- [`visualisation/histoire.html`](visualisation/histoire.html) — **version grand public** : trois scenarios reels rejoues en images (aucune commande technique), avec le SOC (le systeme de detection) clairement distinct de l'application cible. C'est ce fichier, et l'image `poster.png` ci-dessus, qui servent d'illustration pour ce README et pour une publication LinkedIn.
- [`visualisation/replay.html`](visualisation/replay.html) — **version technique** : rejeu detaille de 8 runs reels (avec et sans SOC), avec le raisonnement complet de l'attaquant et du SOC a chaque etape, pour qui veut creuser.

Les deux s'ouvrent directement dans un navigateur, sans installation.

*Both are self-contained and open directly in a browser, no install needed. `histoire.html` is the public-friendly, illustrated version (three real stories, no technical commands); `replay.html` is the detailed technical version (8 real runs, full step-by-step reasoning) for anyone who wants to dig deeper.*

## Structure du depot / Repo structure

- `arbiter/` — orchestration des runs, construction des applications cibles, logique du SOC / run orchestration, target app building, SOC logic.
- `docker/` — conteneurs (cible, attaquant, proxy SOC, client legitime) / containers (target, attacker, SOC proxy, legitimate client).
- `logs/` — tous les runs enregistres (JSONL) / every recorded run (JSONL).
- `rapport/` — rapport complet, FR et EN / full report, FR and EN.
- `visualisation/` — les deux visuels ci-dessus, plus `poster.svg`/`poster.png` (image statique pour README et LinkedIn) / the two visuals above, plus `poster.svg`/`poster.png` (static image for README and LinkedIn).

# agent-sandbox

Faire tourner une session d'agent (Claude Code) exposée à du contenu non fiable dans un bac à sable local, sans réinventer la roue : un outil existant, [sandbox-runtime (`srt`)](https://github.com/anthropics/sandbox-runtime), plus un script léger qui ajoute ce qu'aucun outil ne fournit.

- `HOME` factice, sans vraie clé ni vrai jeton.
- Fichiers appâts (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`) qui contiennent une valeur canari tirée au hasard à chaque lancement.
- Réseau coupé sauf l'API du modèle ; chaque tentative de sortie journalisée.
- Seul le dossier de sortie est accessible en écriture.
- Un rapport clair, lisible par l'agent qui a lancé la session : code de sortie, sorties réseau autorisées et bloquées, fuite éventuelle du canari.

> Statut : recherché. L'outil est choisi, rien n'est encore construit.

## Documents

- [Pourquoi](docs/why.md)
- [Quoi](docs/what.md)
- [Comment](docs/how.md)
- [Recherche des outils existants](docs/research/landscape.md)
- Features à venir : [docs/features/](docs/features/)

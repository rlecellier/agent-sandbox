# Pourquoi agent-sandbox

> Statut : prototypé. Voir [how.md](how.md) pour le choix d'outil et les résultats du prototype.

## Le problème

Un agent qui traite du contenu non fiable (une page web, un dépôt inconnu, un texte piégé) peut être manipulé par ce contenu. S'il tourne directement sur la machine de l'utilisateur, il a accès à ses fichiers, à ses secrets et au réseau : une injection de prompt réussie peut lire une clé et l'envoyer ailleurs.

Le besoin est apparu dans [repo-auditor](https://github.com/rlecellier/repo-auditor), en concevant `create-unsafe-test-repo` : l'agent qui construit des dépôts de test volontairement piégés manipule du texte d'injection, sur une machine qui contient de vrais secrets (section « Protéger la machine qui construit » de `docs/features/create-unsafe-test-repo/decisions.md` dans ce dépôt).

Plus largement : à chaque fois qu'on a besoin de sandboxer un agent, on veut pouvoir le faire sans tout refaire.

## Vision à terme

Une mécanique de bac à sable réutilisable : quand on a besoin de sandboxer un agent, on utilise l'outil qu'on a choisi et configuré. Toute session d'agent exposée à du contenu non fiable est concernée ; par exemple, un futur agent web qui fait des recherches.

## Ce que l'on accepte comme limite

Un bac à sable local tourne sur la machine qu'il protège. Il réduit ce qu'un agent peut atteindre (fichiers, secrets, réseau), sans en faire un environnement jetable : il partage le noyau de la machine. Pour isoler complètement, [repo-auditor](https://github.com/rlecellier/repo-auditor) utilise une VM GitHub Actions jetable ; ce dépôt ne la remplace pas.

## Pourquoi un outil existant

On ne réinvente pas la roue : on choisit un outil de sandboxing d'agents existant et on le configure. Il n'existe pas de spécification commune ; `srt` (sandbox-runtime d'Anthropic) est l'outil le plus utilisé, car c'est le moteur du bac à sable de Claude Code. Le prototype l'a remplacé par Docker et un proxy à liste blanche, pour ne rien modifier sur la machine hôte ([how.md](how.md)).

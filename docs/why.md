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

## Modèle de menace

Contre quoi on se protège, et jusqu'où. Ce modèle fixe les priorités : une protection qui ne répond à aucune ligne ci-dessous attend.

### Les attaquants réalistes

Du plus fréquent au plus rare :

1. **Le voleur générique.** Un paquet, un script de build ou de test, un `Makefile`, une tâche d'éditeur ou un `.envrc` rafle ce qui traîne : variables d'environnement, `~/.npmrc`, `~/.aws`, `~/.ssh`, jetons GitHub ou Claude, portefeuilles. Il ne vise personne et ne cherche pas à savoir s'il est dans une sandbox. Les registres (npm, alertes GitHub, outils comme Socket) retirent ces paquets, mais après coup : un paquet malveillant reste en ligne de quelques heures à quelques jours.
2. **L'injection qui manipule l'agent.** Un README, une issue, un commentaire, une page web ou un fichier de config de l'agent (`.claude/settings.json`, `.mcp.json`, `CLAUDE.md`) donne des consignes, et l'agent les suit avec ses propres outils. C'est le risque propre aux agents, et aucun scanner ne le filtre de façon fiable.
3. **Le résultat piégé.** Ce qui sort de la sandbox (un dépôt produit, le rapport) piège celui qui le lit : un hook git, une injection adressée à l'agent parent.
4. **L'abus des droits laissés.** Brûler le quota de l'API, ou faire sortir des données par un canal autorisé (l'API du modèle elle-même, un domaine de la liste blanche).
5. **L'évasion du conteneur** par une faille du noyau. Rare et chère : elle relève d'une attaque ciblée, pas d'une session d'audit ordinaire.

### La règle : rien à voler, rien à casser, rien qui ressorte sans contrôle

- **Rien à voler** : `HOME` factice, aucun vrai secret dans la sandbox, le vrai jeton seulement dans le proxy du jeton, qui n'accepte que la session et que l'API du modèle. L'entrée ne contient que les fichiers suivis du dépôt.
- **Rien à casser** : entrée en lecture seule, sortie dans un dossier dédié, utilisateur non root sans capacités, limites de ressources.
- **Rien qui ressorte sans contrôle** : réseau en liste blanche (IPv4 et IPv6), collecte qui refuse liens, fichiers spéciaux et fichiers qui exécutent du code, rapport dont les champs écrits par l'agent sont marqués non fiables.

Avec ces trois garanties, même un voleur qui s'exécute pleinement ne repart avec rien d'utile. C'est le niveau visé pour la sécurité.

Une sandbox de recherche web ouvre forcément le réseau plus largement, et un agent manipulé peut alors faire sortir des données dans une URL. Elle ne s'appuie donc pas sur le filtrage : elle ne contient rien à faire sortir (pas de secret, pas de code privé). Recherche web et audit de code sont deux types de sandbox distincts.

### Se protéger et observer : deux plafonds différents

- **Se protéger** : le plafond dépend de ce qu'il y a à perdre. La règle ci-dessus le couvre.
- **Observer** : le plafond dépend de ce qu'on veut apprendre. Un agent qui détecte la sandbox (`TracerPid`, appâts trop reconnaissables) ou qui passe par un chemin détourné dégrade le rapport, pas la sécurité : il ne vole rien de plus. Ces contournements se traitent selon le besoin des clients (repo-auditor), pas en urgence.

### Ce qu'on ne couvre pas, exprès

- Une VM par session, ou un noyau isolé (gVisor) : pas tant qu'on ne fait pas tourner régulièrement des contenus hostiles et ciblés, ou que la machine qui lance la sandbox garde des accès sensibles impossibles à retirer. Pour tester le côté hôte, il y a la [machine hôte simulée](features/simulated-host/).
- La résistance aux failles du noyau.
- Cacher la sandbox à tout prix.

Comment on teste ces garanties : [test-policy.md](test-policy.md).

## Pourquoi un outil existant

On ne réinvente pas la roue : on choisit un outil de sandboxing d'agents existant et on le configure. Il n'existe pas de spécification commune ; `srt` (sandbox-runtime d'Anthropic) est l'outil le plus utilisé, car c'est le moteur du bac à sable de Claude Code. Le prototype l'a remplacé par Docker et un proxy à liste blanche, pour ne rien modifier sur la machine hôte ([how.md](how.md)).

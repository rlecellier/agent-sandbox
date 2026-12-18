# Comment construire agent-sandbox

> Statut : recherché. Le choix de l'outil vient de [research/landscape.md](research/landscape.md) ; rien n'est encore construit.

## Idées de départ

- Partir des outils de sandboxing d'agents existants, devenus populaires depuis quelques mois, plutôt que d'en écrire un.
- Pistes citées par l'utilisateur : le dépôt Sandcastle de Matt Pocock, et Firstmate. Vérifié par la recherche : Sandcastle fait tourner des agents de code dans des bacs à sable, mais son bac à sable Linux laisse le réseau ouvert ; Firstmate fait travailler une équipe d'agents dans des worktrees git (treehouse) et n'utilise aucune bibliothèque de sandboxing. Les deux sont écartés.
- L'utilisateur estime que l'agent connaît mieux que lui les standards du domaine : le choix de l'outil passe par une recherche.

## Réponses de la recherche

- **Outil :** `srt` (sandbox-runtime d'Anthropic, le moteur du bac à sable de Claude Code), qui enveloppe tout le processus : `srt --settings <fichier> claude -p ...`. Solution de repli : nono (Landlock et seccomp, liste de domaines autorisés, journal des connexions autorisées et bloquées), si `srt` ne sait pas journaliser toutes les sorties réseau sous Linux.
- **Sur quoi reposent ces outils :** des restrictions du système (bubblewrap, Landlock, seccomp) ou des microVM. La v1 est locale.
- **Comment un skill s'en sert :** un script unique, qui prend la commande de l'agent, le prompt, les dossiers d'entrée et le dossier de sortie, et écrit le rapport à côté des sorties.

## Questions ouvertes

- Journal réseau : réponse de la recherche ciblée (fin de [research/landscape.md](research/landscape.md)) : lancer `srt --debug` ; le script lit sur stderr les lignes `[SandboxDebug]` (une par requête, autorisée ou refusée), les horodate et en fait le tableau du rapport. Version de `srt` figée, car ce format n'est pas une API stable. Repli pour les requêtes autorisées : un petit proxy de journalisation via `network.parentProxy`. Reste à vérifier au prototype : que ces lignes couvrent toutes les connexions, qu'on les sépare bien du stderr de `claude`, et qu'une connexion qui ignore le proxy est bien coupée.
- Quels domaines le jeton doit-il joindre en plus de `api.anthropic.com` ? Se découvre pendant le développement : on part de la liste minimale et on ajoute ce que le journal montre comme bloqué et nécessaire.
- Durée de validité exacte d'un jeton `setup-token`, et comment le renouveler. unverified

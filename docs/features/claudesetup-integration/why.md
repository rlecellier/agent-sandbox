# Pourquoi claudesetup-integration

> Statut : idée. Recueillie à partir du pitch de l'utilisateur ; rien n'est encore conçu.

## Le problème

L'utilisateur a déjà un dépôt, claudeSetup : un kit pour exécuter Claude Code dans des conteneurs Docker isolés, conçu pour lancer plusieurs sessions de développement en parallèle sur des worktrees git. Il gère déjà un jeton `claude setup-token` généré une fois et injecté à chaque lancement. agent-sandbox et claudeSetup lancent tous deux des agents isolés, avec des buts et des techniques différents (contenu non fiable et `srt` d'un côté, développement parallèle et Docker de l'autre).

## Vision à terme

Reprendre claudeSetup pour l'intégrer dans agent-sandbox : une évolution future, pas la première version.

## Lien avec le projet

- La v1 d'agent-sandbox repose sur `srt`, pas sur Docker. To confirm : l'intégration garde-t-elle Docker comme second mode d'isolation, ou adapte-t-elle claudeSetup à `srt` ?

## Questions ouvertes

- Que reprend-on de claudeSetup : la gestion du jeton, les images par langage, les projets enregistrés, tout ? To confirm (not in the pitch)
- Que devient le dépôt claudeSetup ensuite ? To confirm (not in the pitch)

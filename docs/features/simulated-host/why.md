# Pourquoi une machine hôte simulée

> Statut : idée. Recueilli à partir de la proposition de l'utilisateur ; rien n'est conçu.

## Le problème

Les tests de la sandbox qui visent la machine hôte tournent aujourd'hui sur la vraie machine du développeur. To confirm : l'utilisateur a choisi l'usage « tests seulement », dont la description citait ces scénarios côté hôte :
- l'hôte joignable par la passerelle, en IPv4 et en IPv6 ;
- un processus de l'hôte qui utilise le proxy du jeton ;
- une sortie collectée qui exécute du code quand on l'ouvre ;
- l'agent parent qui lit le rapport.

L'utilisateur propose une piste à explorer : simuler une machine hôte qui lance elle-même le Docker de la sandbox. Il précise : « Docker in Docker, c'est pas bien ».

## Vision à long terme

Faire tourner cette machine hôte simulée en CI après la version locale. La CI est l'objet de l'issue #12.

## Abandonné dans la proposition

Utiliser la machine simulée pour les lancements normaux. L'utilisateur l'a réservée aux tests ; l'usage normal reste sur le Docker de la machine.

## Lien avec le projet

- `docs/how.md`, « Pourquoi pas une micro-VM » : cette section écarte une VM comme confinement de chaque lancement. La feature ne vise que les tests, donc pas de conflit direct. To confirm, si la piste aboutit à une VM.
- Règle du projet « ne rien modifier sur la machine hôte » (décision de l'utilisateur pendant le prototype) : la machine simulée doit s'y plier. To confirm (not in the pitch).
- Règle « tests uniquement sur des cibles sans valeur » (`CLAUDE.md`) : elle s'applique aussi sur la machine simulée. To confirm (not in the pitch).

## Questions ouvertes

- Qu'est-ce qui, dans Docker in Docker, n'est « pas bien » pour l'utilisateur : le mode `--privileged`, l'isolation, la complexité ? To confirm.
- Quels scénarios doivent passer sur la machine simulée dans la première version ? To confirm (not in the pitch).

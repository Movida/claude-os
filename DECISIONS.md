# Les choix de conception

Fabriqué par `outils/decisions.sh` à partir des lignes « Choix : » des messages de commit : ne pas le modifier à la main. Une ligne par choix, dans l'ordre où ils ont été faits ; un choix d'une étape peut en remplacer un d'avant. L'explication entière est dans le message du commit, à côté du code : `git log --grep='<quelques mots de la ligne>'`.

## Étape 01 ([le récit](historique/01.md))

- La façon de travailler : Claude écrit tout et justifie chaque choix en commentaire, David apprend en lisant ; pas d'exercices (décidé par David)
- Le but : le vrai Claude Code, par une couche de compatibilité Linux ; écarté : un agent maison, que l'abonnement de David n'autorise pas (décidé par David)
- Les lignes attendues d'un démarrage, entières et dans l'ordre ; écarté : chercher chacune n'importe où dans le journal
- Le démarrage par le BIOS (legacy), 512 octets en assembleur ; un chargeur UEFI plus tard

## Étape 02a ([le récit](historique/02.md))

- La GDT en modèle plat, comme Linux ; la protection de la mémoire viendra de la pagination

## Étape 02b ([le récit](historique/02.md))

- Le chargeur en deux étages, le second lu en LBA par le BIOS
- La place d'un BPB naît avec le chargeur en deux étages ; écarté : dès 01, elle disparaîtrait en 02a, qui n'a que 19 octets de libres
- Les tables du démarrage : le premier Gio à l'identique, en pages de 2 Mio

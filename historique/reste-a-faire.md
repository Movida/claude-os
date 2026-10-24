# Reste à faire

**Dans le noyau**

- **Page de garde sous la pile du noyau** (étape 4, avec la pagination du noyau). Le chargeur projette le premier Gio en pages de 2 Mio, sans trou : une pile qui déborde descend en silence dans la .bss (IDT, GDT, TSS, pile de secours), puis dans le code, et finit en triple faute (vérifié avec une récursion infinie). Il faut des pages de 4 Kio pour le noyau et une page non projetée sous la pile : le débordement deviendra une faute de page, puis une double faute traitée sur la pile de secours (IST), avec un message clair.

**Pour le vrai matériel**

- **Démarrage sur clé USB.** Pour une clé, certains BIOS « émulent » une disquette et réécrivent les octets 3 à 0x5A du secteur 0, où ils croient trouver un BPB (BIOS Parameter Block, la description d'un système de fichiers FAT). Le secteur 0 leur laisse cette place depuis l'étape 02b : à essayer sur une vraie clé.

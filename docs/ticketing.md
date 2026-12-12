# Support / ticketing

Mini service desk intégré au bastion : les utilisateurs déclarent un incident
depuis le portail (`/support`) au lieu d'appeler, échangent avec le support dans
un chat, et le support traite les tickets dans `/admin/tickets` (ou depuis Slack).

## Parcours

| Qui | Où | Quoi |
|-----|----|------|
| Utilisateur | `/support` | déclare un incident (objet, catégorie, application, impact, description), voit ses tickets |
| Utilisateur | `/support/{id}` | chat avec le support, « Mon problème est résolu », « Le problème persiste », fermer |
| Admin portail | `/admin/tickets` | file filtrable (statut, catégorie, recherche `INC-…`), badge « à traiter » dans la sidebar |
| Admin portail | `/admin/tickets/{id}` | chat, statut, priorité, assignation (une adresse e-mail assignée reçoit les notifications) |
| Admin portail | `/admin/tickets/settings` | activation, destinataires, catégories, liaison Slack |

Statuts : `open` (nouveau) → `in_progress` → `waiting_user` → `resolved` → `closed`.
Transitions automatiques : une réponse du support sur un ticket nouveau le passe
« en cours » ; une réponse du demandeur sur « en attente » le repasse « en cours »,
sur « résolu » le rouvre. Un ticket fermé n'accepte plus de messages.

Le chat se met à jour par polling (5 s, 30 s onglet masqué) ; il fonctionne aussi
sans JavaScript (formulaire classique).

## Notifications e-mail

Via l'outbox SMTP existante (jamais d'envoi sur le chemin de la requête).

- **Destinataires par défaut** + **destinataires de la catégorie** + **assigné** (si e-mail) :
  nouveau ticket, message du demandeur, fermeture / résolution par le demandeur.
- **Demandeur** (option « Prévenir le demandeur ») : accusé de réception, réponses
  du support, changements de statut.
- Les e-mails de chat sont limités à un par ticket et par audience toutes les 10 min.

## Slack (espace gratuit compatible)

### Mode webhook — notifications seules

1. api.slack.com/apps › *Create New App* › *From scratch*.
2. *Incoming Webhooks* › activer › *Add New Webhook to Workspace* › choisir le canal.
3. Coller l'URL `https://hooks.slack.com/services/…` (seul hôte accepté).

### Mode bot — un fil par ticket, réponses depuis Slack

1. *OAuth & Permissions* › Bot Token Scopes : `chat:write`, `users:read`,
   `channels:history` (canal public) et/ou `groups:history` (canal privé).
   Installer l'app, copier le *Bot User OAuth Token* (`xoxb-…`).
2. *Basic Information* › copier le *Signing Secret*.
3. *Event Subscriptions* › Request URL `https://<portail>/api/integrations/slack/events`,
   bot events `message.channels` (+ `message.groups` pour un canal privé).
4. `/invite @app` dans le canal, renseigner son ID (`C0…`). Une catégorie peut viser
   un autre canal.

Chaque ticket ouvre un message parent ; les messages du portail sont postés dans le
fil, et toute réponse humaine dans le fil est transmise au demandeur. Commandes dans
le fil : `!encours`, `!attente`, `!resolu`, `!ferme`.

Sécurité : `/api/integrations/slack/events` est public côté nginx (pas de SSO) mais
chaque requête est authentifiée par la signature HMAC Slack (fenêtre de rejeu 5 min,
corps ≤ 64 Kio). Les secrets Slack sont chiffrés (Fernet) et jamais réaffichés. Le
texte utilisateur est échappé (`& < >`) : impossible de déclencher `@channel`.
Les appels sortants passent par une file mono-thread ; un échec est journalisé
(`BST-TKT-3001`, au plus une ligne / 10 min) sans bloquer l'utilisateur.

## Audit

Domaine `TKT` : `BST-TKT-0001` création, `0002` statut, `0003` assignation,
`0004` priorité, `1001` paramètres, `1002`/`1003` catégories, `2001` signature
Slack invalide, `3001` envoi Slack en échec.

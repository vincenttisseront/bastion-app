# Étude — accélérer `/admin/logs` (accès aux journaux, application des filtres)

_v0.11.20 · 2026-12-04_

## 1. Constat

Chaque action sur l'onglet **Audit** (frappe dans « Recherche », clic sur une vue, changement
de page, ajout d'un filtre) est un **GET complet** de `/admin/logs` (`form[data-live-search]`,
debounce 400 ms → `requestSubmit()`). Le serveur reconstruit alors **toute** la page, et le coût
de cette reconstruction n'a presque rien à voir avec les 50 lignes affichées.

Requêtes exécutées à **chaque** chargement (`admin_logs_page`, [admin_logs.py:405](../app/web/admin_logs.py)) :

| # | Appel | Nature | Coût |
|---|-------|--------|------|
| 1 | `compute_integrity(db)` | **lit toute la table** `audit_logs` (JSON `details` inclus) + SHA-256 ligne à ligne | **O(N)**, de loin le poste dominant |
| 2 | `base.count()` | total exact | full scan dès qu'un filtre texte est actif |
| 3 | `base.offset().limit(50)` | page | rapide sans filtre texte |
| 4 | `SELECT DISTINCT action` | liste du `<select>` Action | ~20 ms |
| 5 | `count_uncatalogued_types` | `DISTINCT event_code LIKE '%-0000'` | ~20 ms |
| 6 | `_ensure_system_views` (+ `commit` possible), `_merge_saved_view_filters`, `_get_columns`, `_list_views`, `get_container_logs_config`, `list_loggable_apps`, `llm_ui_context`, contexte de base | config DB (SQLCipher, NullPool : un open/close sérialisé par session) | petits mais nombreux |

Et si un filtre **Criticité / Résultat / Domaine** (donc la vue système **« Sécurité ★ »**) ou un
CIDR non aligné est actif, `list_admin_log_entries` bascule en mode Python : il charge les
**5 000 lignes les plus récentes**, sérialise chacune (`serialize_audit_row`), puis filtre en
mémoire ([admin_logs_query.py:462](../app/web/admin_logs_query.py)).

## 2. Mesures

Bench local : SQLite simple (sans chiffrement), 200 000 lignes synthétiques réalistes,
meilleur de 3 essais. Script : `bench_logs.py` (scratchpad de la session, reproductible).

| Scénario | Temps |
|----------|------:|
| `compute_integrity` | **3 069 ms** |
| Liste sans filtre (count + distinct + page) | 79 ms |
| `q=lacam` (terme rare, ILIKE sur 6 colonnes dont `CAST(details)`) | **1 126 ms** |
| `q=user12 failed` (2 termes) | 654 ms |
| `actor=user12` | 248 ms |
| Vue **Sécurité** (`severity_min=WARNING`, chemin Python) | **1 214 ms** |
| `status=error` (chemin Python) | **1 212 ms** |
| … dont `serialize_audit_row` × 5 000 seul | 1 099 ms (0,22 ms/ligne) |
| Page 40 (OFFSET 1950) | 70 ms |
| `q=failed` : count exact + page | 512 ms |
| `q=failed` : **page seule** (LIMIT 50, sans count) | **2 ms** |
| `q=failed` : count plafonné à 1 001 | 16 ms |
| `q=lacam` (rare) : page seule | 596 ms |
| `severity IN (…)` fait **en SQL** (count + page) | 217 ms |

**Projection en production.** Les cibles visibles sur la capture (`audit_log:76208`) indiquent
environ 76 000 lignes. Tout est linéaire en N, donc aujourd'hui on a environ **1,2 s d'intégrité
+ 0,4 s de recherche ≈ 1,6 à 2 s par frappe**, sans compter le surcoût SQLCipher. **Aucune
rétention n'est appliquée à `audit_logs`** (seuls break-glass et ancres SSO sont purgés), et
l'enrichissement SIEM ajoute des lignes `system:llm` en continu. La page ralentit donc chaque jour.

Effet aggravant : avec la recherche en direct, chaque pause dans la frappe lance une navigation
complète. Le navigateur abandonne la précédente, mais **le serveur la calcule jusqu'au bout**
(route `def` synchrone, donc thread du pool occupé). Taper « lacam » en 2 ou 3 fois coûte
2 à 3 × 2 s de CPU et de base de données, et les requêtes se mettent en file.

### Défaut fonctionnel trouvé au passage

En mode Python, le filtrage ne porte **que sur les 5 000 lignes les plus récentes**. Le total
affiché pour la vue « Sécurité » (ou « Résultat = erreur ») est donc **faux** dès que la table
dépasse 5 000 lignes, et les événements plus anciens sont invisibles même avec une plage de dates.

## 3. Recommandations (par rapport gain / effort)

### P0 — gains immédiats, risque faible

**R1. Sortir `compute_integrity` du rendu de la page** (gain ≈ 1,2 s aujourd'hui, 3 s à 200 k).
Le badge « Intégrité 100 % » n'a pas à bloquer l'affichage des journaux.
- Cache mémoire du résultat, avec pour clé `(max(id), count)` et un TTL de quelques minutes.
  Le calcul ne se refait qu'à l'arrivée de nouvelles lignes, au plus une fois par TTL.
- Mieux : le calculer dans le scheduler existant (cf. `health_scheduler`) et afficher la dernière
  valeur avec son horodatage (« validée il y a 3 min »).
- Le badge se charge ensuite via `fetch('/admin/logs/integrity')` après le rendu.
- L'export PDF garde un calcul à la demande (rare, c'est acceptable).

**R2. Ne plus calculer de total exact pour les recherches texte** (512 → 16 ms sur `q=failed`).
Utiliser `SELECT count(*) FROM (… LIMIT 1001)` et afficher « plus de 1 000 entrées ». La page
elle-même (`ORDER BY created_at DESC LIMIT 50`) s'arrête dès 50 correspondances : **2 ms** pour
un terme fréquent. Le nombre de pages devient « page suivante tant qu'il y a des résultats ».

**R3. Mettre en cache ce qui change rarement**
- `DISTINCT action` : cache mémoire de 60 s, ou liste issue du catalogue `EVENTS` complétée par
  les actions historiques.
- `count_uncatalogued_types` : même traitement, ou chargement asynchrone avec le badge d'intégrité.
- `_ensure_system_views` : ne l'exécuter qu'à la première visite (flag en mémoire par utilisateur),
  pas à chaque requête, et jamais dans `/admin/logs/stream`.

**R4. Côté navigateur : remplacer la navigation complète par un rechargement partiel du tableau**
- La route rend seulement le fragment `#audit-table-wrap` (tableau, pagination, compteur, puces
  de filtres) quand `?partial=1` ou `HX-Request`/`X-Requested-With` est présent.
- Le JS fait un `fetch` avec un **`AbortController`** : chaque nouvelle frappe annule la requête
  précédente (côté client ; côté serveur, voir R1/R2 pour que l'annulation coûte peu), puis met à
  jour l'URL avec `history.replaceState` pour garder des liens partageables.
- Avec R1 à R3, le fragment coûte environ 20 à 80 ms au lieu de 1,6 à 2 s, et le layout,
  la sidebar, `llm_ui_context` ou le catalogue ne sont plus re-rendus à chaque frappe.
- Bonus : debounce passé à 300 ms et ne rien envoyer en dessous de 2 caractères.

### P1 — supprimer le chemin Python (correctif + perf)

**R5. Filtrer Criticité / Domaine / Résultat en SQL** (1,2 s → environ 50 à 200 ms, et le total redevient juste).
- Une migration renseigne `severity` (catalogue, ou `historical_severity_from_result` pour les
  lignes sans `event_code`) et ajoute deux colonnes indexées, `domain` et `result`
  (success/error/info), calculées **à l'écriture** dans `log_action` avec la logique actuelle
  de `serialize_audit_row`.
- `severity_min` devient `severity IN (rangs ≥ X)`, et domaine et résultat deviennent des égalités.
- Index composite `(severity, created_at DESC)` pour la vue « Sécurité », la plus utilisée.
- Le CIDR non aligné reste le seul cas en Python (rare) : sur Postgres, `inet <<= cidr` règle aussi ce cas.
- Effet secondaire : `serialize_audit_row` n'est plus appelé que sur les 50 lignes affichées.

**R6. Pagination par curseur** (`created_at, id < dernier vu`) à la place de `OFFSET`. Le gain
est faible aujourd'hui (70 ms en page 40) mais l'approche est nécessaire avec R2 (plus de total exact) et pour le live.

### P2 — recherche plein texte et volumétrie

**R7. Index de recherche texte.** La recherche `q` fait `ILIKE '%terme%'` sur 6 colonnes, dont
`CAST(details AS TEXT)` : c'est un full scan pour un terme rare (596 ms même sans count), et rien ne peut l'indexer.
- **Si le hot store Postgres est actif pour `audit_logs`** : colonne générée `search_text`
  (acteur, action, cible, IP, code, détails), index **GIN `pg_trgm`** (`postgres:16-alpine`
  embarque l'extension). `ILIKE '%lacam%'` devient alors indexable (quelques ms) sans changer la sémantique.
- **Si la base reste SQLCipher** : table virtuelle **FTS5** alimentée par trigger (à vérifier :
  FTS5 compilé dans `sqlcipher3`). Repli : appliquer une fenêtre par défaut de 30 jours quand `q`
  est saisi sans dates, puisque l'index `created_at` borne alors le scan.
- Séparer « recherche rapide » (acteur, action, cible, IP, code) et « recherche dans les détails »
  (case à cocher, ou champ `detail` existant) : l'essentiel du coût vient du `CAST` du JSON.

**R8. Rétention et archivage de `audit_logs`.** C'est la seule mesure qui borne N durablement.
- Rétention configurable (par ex. 180 jours en base chaude), avec export ou archive signée avant
  purge. Le SIEM reçoit déjà le flux, l'historique long y est donc conservé.
- Moins écrire : les deux lignes `llm.siem_enrichment` par événement (capture) pourraient aller
  dans une table ou un niveau à part, ou ne pas être journalisées dans l'audit.

**R9. Intégrité réellement incrémentale** (si le badge doit rester exact en temps réel).
Stocker à l'insertion un `chain_hash = sha256(prev_hash || payload)` par ligne. La vérification
devient incrémentale (depuis le dernier point vérifié) et prouve vraiment l'absence d'altération.
Aujourd'hui, le score ne dépend que d'un drapeau `details.tampered`.

### P3 — autres onglets (déjà corrects)

- **Accès apps / Containers** : lecture de fin de fichier en remontant depuis la fin
  (`_read_tail_bytes`), suivi par offset toutes les 0,8 s, Docker via proxy. Rien de bloquant.
  Seul point : chaque consultation écrit une ligne d'audit, ce qui est voulu et peu coûteux.
- **Live audit (SSE)** : une requête par seconde et par onglet ouvert, sur `id > last_id` (PK),
  donc peu coûteuse. Évolution possible : `LISTEN/NOTIFY` (Postgres) ou un bus en mémoire alimenté
  par `log_action`, pour supprimer le polling.

## 4. Plan proposé

| Lot | Contenu | Effort | Gain attendu (≈ 76 k lignes) |
|-----|---------|--------|------------------------------|
| **1** | R1 + R2 + R3 | ½ à 1 j | 1,6–2 s → **~100–300 ms** par filtre |
| **2** | R4 (fragment + AbortController) | 1 j | ~30–80 ms perçus, plus de rechargement de page, plus de requêtes en file |
| **3** | R5 + R6 (migration `severity`/`domain`/`result`) | 1–2 j | vue Sécurité 1,2 s → <100 ms, **totaux justes** |
| **4** | R7 + R8 (+ R9) | 2–3 j | recherche texte en ms et coût stable dans le temps |

Le lot 1 suffit à faire disparaître la latence visible sur la capture. Le lot 3 corrige en plus
un défaut fonctionnel (filtres limités aux 5 000 dernières lignes).

### Lot 1 — réalisé (branche `perf/admin-logs-lot1`)

- Intégrité : cache par processus et par moteur (`app/web/admin_logs_cache.py`), TTL de 5 min,
  un seul calcul à la fois. La page affiche la dernière valeur connue ou « calcul en cours… »,
  puis le navigateur appelle `GET /admin/logs/integrity` (503 si le stockage chaud est injoignable).
  L'export PDF garde un calcul frais.
- Totaux : une page incomplète donne le total exact sans `COUNT`. Pour les recherches par
  sous-chaîne (`q`, détail, acteur, IP), le comptage est plafonné à page courante + 1 000 lignes,
  et l'interface affiche alors « 1000+ » et « 1 / 20+ ». Exports et récap mail gardent des totaux exacts.
- Caches de 60 s pour la liste des actions et les types non catalogués. Vue système « Sécurité »
  vérifiée une seule fois par utilisateur et par processus.

Mesure : temps passé en base pour un rendu, 200 000 lignes, caches chauds.

| Scénario | Avant | Après |
|----------|------:|------:|
| Sans filtre | 1 764 ms | 12 ms |
| `q=failed` | 2 456 ms | 25 ms |
| `q=user12 failed` | 2 829 ms | 221 ms |
| `actor=user12` | 1 850 ms | 32 ms |
| `q=lacam` (rare) | 3 467 ms | 596 ms (un seul scan au lieu de deux ; la suite relève du lot 4, R7) |
| `action=waf_block` | 2 668 ms | 169 ms |

Le badge d'intégrité coûte toujours environ 3 s à froid, mais une fois par 5 min et sans bloquer la page.

### Points à confirmer en production
- Le hot store Postgres est-il actif pour `audit_logs` ? (Admin → Général → Stockage chaud.)
  Cela détermine la variante de R7.
- Volume réel : `SELECT count(*), min(created_at) FROM audit_logs;` et nombre de lignes par jour.
- Temps serveur réel : chronométrer `compute_integrity` dans les logs avant et après le lot 1.

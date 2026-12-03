# HANDOVER.md — PatchGuard (Zyrelyx Global AI Hackathon)

> **LIRE IMPÉRATIVEMENT AVANT TOUTE MODIFICATION.** Ce fichier coordonne le travail en parallèle entre **l'Agent CLI (Backend & Sécurité)** et **l'Agent IDE Antigravity (Frontend & UX)** sans conflits de fichiers.

---

## 1. Vision & Objectif Hackathon
- **Nom :** `PatchGuard` — *Autonomous Multi-Agent SecOps & Supply-Chain Auditor*
- **Échéance :** Zyrelyx Global AI Hackathon — Deadline **7 déc. 2026 à 06h00 WAT** (`12:00am EST`). Objectif déploiement + vidéo : **dimanche 6 déc. soir**.
- **Stack :** Next.js (App Router, TypeScript, Tailwind CSS), Zod, `lucide-react`, Groq Cloud API (backend uniquement), OSV.dev API (gratuit, sans clé), GitHub REST API (repos publics), déploiement tout-en-un sur **Vercel**.
- **Critères juges :** 35 % Architecture & Engineering Depth · 25 % Innovation · 25 % Real-World Utility & Scalability · 15 % Execution & Demo Clarity.

---

## 2. Séparation stricte des territoires (Anti-conflit CLI ↔ IDE)

| Territoire | Propriétaire | Fichiers |
|---|---|---|
| **Contrat JSON partagé** | Figé (validation commune) | `src/types/audit.ts` |
| **Backend, Sécurité & Agents IA** | **Agent CLI** | `src/lib/**`, `src/app/api/**`, `src/data/demos.ts`, `tests/**`, `README.md` |
| **Interface Utilisateur & UX** | **Agent IDE Antigravity** | `src/app/page.tsx`, `src/app/layout.tsx`, `src/app/globals.css`, `src/components/**` |

**Règle d'or :** L'Agent IDE ne modifie pas `src/lib/**` ni `src/app/api/**`. L'Agent CLI ne modifie pas `src/components/**` ni `src/app/page.tsx`. Les deux s'alignent strictement sur `src/types/audit.ts`.

---

## 3. Architecture du pipeline (6 étapes rapides = zéro timeout Vercel)

Pour éviter le timeout Serverless de Vercel et offrir une **trace temps réel** aux juges, le frontend orchestre les 6 endpoints séquentiellement :

1. `POST /api/collect`
   - Entrée : `{ mode: "github", repoUrl }` **ou** `{ mode: "snippet", files: CollectedFile[] }`
   - Sécurité : Validation stricte d'URL `https://github.com/<owner>/<repo>` (anti-SSRF), filtrage des fichiers pertinents (`package.json`, `requirements.txt`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/*.yml`, auth/API routes), bornage strict en taille/tokens, **exclusions anti-prompt-injection**, + **analyse statique déterministe** (regex secrets, `Dockerfile root`, `dangerouslySetInnerHTML`, `eval`, etc.).
2. `POST /api/osv`
   - Entrée : `{ dependencies: ParsedDependency[] }`
   - Interroge l'API publique `https://api.osv.dev/v1/querybatch` pour récupérer les **vraies CVEs** (sans hallucination).
3. `POST /api/agents/triage` (**Agent 1 — Surface Mapper**)
   - Cartographie la stack, les points d'entrée, et priorise les fichiers critiques.
4. `POST /api/agents/audit` (**Agent 2 — AppSec & IaC Auditor**)
   - Croise fichiers + findings statiques + CVEs OSV.dev pour produire des vulnérabilités sourcées (`file`, `lineRange`, `evidence`).
5. `POST /api/agents/verify` (**Agent 3 — Red Team Verifier**)
   - Challenge chaque alerte par rapport aux preuves brutes, élimine les faux positifs, recalibre les sévérités (`critical | high | medium | low`) et explique les rejets.
6. `POST /api/agents/remediate` (**Agent 4 — Patch Architect**)
   - Génère un **patch minimal (`before` / `after` / `unifiedDiff`)**, un plan d'action priorisé et un score de posture sécurité (`0–100`).

### Gestion des pannes & Rate Limits Groq
- Tous les appels Groq passent par un client centralisé (`src/lib/groq.ts`) avec :
  - Validation JSON stricte (`Zod`)
  - Retry avec backoff exponentiel sur HTTP `429` / `503`
  - Fallback automatique vers un modèle secondaire vérifié sur Groq (`openai/gpt-oss-120b` → `qwen/qwen3.8-27b` → `openai/gpt-oss-20b`, avec `meta-llama/llama-prompt-guard-2-86m` en garde anti-prompt-injection)
  - Traçabilité du modèle utilisé, latence (`ms`) et statut (`ok | fallback | recovered`) retournés dans `AgentTraceStep` pour affichage transparent dans l'UI.

---

## 4. Exigences Critiques Pré-Soumission (Checklist Devpost)
- **Zéro Login Bloquant :** Le juge doit pouvoir lancer un audit ou cliquer sur **1 des 3 démos pré-chargées** dès l'ouverture de `/` en navigation privée.
- **Sécurité :** `GROQ_API_KEY` uniquement côté serveur (`.env.local` ignoré par Git), jamais de `NEXT_PUBLIC_GROQ_*`.
- **Déploiement :** Tester 100 % en local (`npm run build`, `npm run lint`, tests API) avant de déployer sur Vercel.

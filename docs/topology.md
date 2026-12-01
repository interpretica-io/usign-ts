# Agent topology

| Role | Agent | Local | Remote | Privilege | Used by | Why separate |
|---|---|---|---|---|---|---|
| IUT | `TE_USIGN_TA_IUT` (Agt_A) | rcf.conf, engine host or the Docker container | rcf.conf.remote, `TE_IUT`, suite tree synced to `TE_USIGN_AGENT_DIR` | user; sudo only for the proc_owner control | every group | — |

No other role is needed (decisions.md D3): no network peer, attacker
position or observer applies to a file-based verifier.

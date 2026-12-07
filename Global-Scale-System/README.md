# GLOBAL-SCALE SYSTEM v2 — clearing distribuído multi-região

Plataforma de pagamentos/transferências entre **4 regiões (Europa, Américas, África, Ásia)** e **4 moedas (EUR, USD, MZN, CNY)**, com **8 nós replicados**, **failover automático**, **2PC**, **câmbio**, **banco legado Java (XML/JSON)**, **JWT + TLS + SHA-256/HMAC** e **DFS (NFS)**. Todo o controlo operacional (ligar/desligar/matar nós, injectar falhas, pagamentos, câmbio, consistência, demonstração) está no dashboard web: **não é preciso terminal durante a demonstração**.

## Arquitectura

```
                     Browser (dashboard SPA, JWT)
                               │ HTTP :8080 / HTTPS :8443
                     ┌─────────▼──────────┐   PostgreSQL coord (decisions, fx, líderes, eventos)
                     │   Coordenador      │───────────────────────────────┐
                     │ FastAPI • 2PC •    │   monitor 1 Hz + failover     │
                     │ failover • câmbio  │   recuperação automática      │
                     └─┬────┬────┬────┬───┘                               │
        TLS+JWT+SHA256 │    │    │    │            XML/JSON + SHA-256     ▼
   ┌──────────┬────────┘    │    │    └───────┬───────────────┐   Banco legado (Java)
   │ EU       │ AM          │ AF │ AS         │               │   HTTPS :8110
 ┌─┴──┐◄─►┌──┴─┐        (cada região = 2 nós com BD própria,
 │ n1 │   │ n2 │         replicação par-a-par por outbox + anti-entropia)
 └────┘   └────┘                      DFS (NFS) ← auditoria JSON de coordenador e nós
```

| Camada | Tecnologia |
|---|---|
| Coordenador e nós | Python 3.10+, FastAPI, uvicorn, psycopg 3 |
| Dados | PostgreSQL 16 (um BD por nó + um do coordenador), TLS `verify-full` |
| Legado | Java 17 (`LegacyBank.java`, HTTPS), XML e JSON |
| Segurança | JWT HS256 (validado por cada nó), TLS (CA de laboratório), SHA-256 por mensagem, HMAC-SHA256 na replicação |
| Infra | Docker Compose (IPs fixos 172.28.0.0/24, DNS local dnsmasq `*.gss.local`, NFS), ou supervisor local sem Docker |
| UI | HTML/CSS/JS sem build; SHA-256 calculado no browser |

### Como cada requisito é cumprido
1. **Failover automático** (`services/gss/cluster.py`): o coordenador sonda os 8 nós a cada 1 s; se o líder de uma região falha, a réplica é promovida (época+1) sem intervenção. Também reage no meio de um pedido: `_call_region` marca o nó como caído, promove e repete (operações idempotentes por `txid`).
2. **Gestão de nós na UI** (“Nós e failover”): Ligar, Desligar (SIGTERM), Crash (SIGKILL), Simular falha (503), Latência, Curar, Sincronizar, Promover. Linha temporal de eventos, banners de substituição, toasts automáticos. Regiões África e Ásia incluídas.
3. **Replicação/recuperação** (`node_app.py`): cada mudança vai para o `outbox` na mesma transacção local e é enviada ao par (síncrona best-effort, HMAC). Se o par está em baixo acumula; ao voltar, **anti-entropia** (diff bidireccional de contas e WAL) + drenagem do outbox. As operações são idempotentes e monótonas (`PREPARED < COMMITTED|ABORTED`) ⇒ convergência sem duplicar saldo.
4. **Transacções**: mesma região = ACID local; regiões diferentes = **2PC** (prepare/commit/abort com WAL por nó, saldo retido) com **conversão cambial** (Decimal, arredondamento bancário). **Idempotência**: `idempotency_key` único na BD ⇒ pedidos repetidos/concorrentes devolvem a transacção original (“DUPLICADO”). Recuperação automática retoma transacções a meio (commit idempotente) e reenvia avisos ao legado.
5. **Registos**: dashboard com clientes, contas, saldos, moedas, transacções (detalhe com nós, fases, hashes), extratos e criação de contas (replicada nos dois nós).
6. **Interoperabilidade**: módulo legado em **Java**; transferências vão em **XML**, pagamentos em **JSON**; ACK assinado (`ackHash`) verificado pelo coordenador.
7. **Segurança**: JWT (perfis admin/operador/auditor; cada nó valida o token sozinho), TLS em tudo (inclui PostgreSQL), SHA-256 em cada mensagem, HMAC na replicação.
8. **Infra**: `docker-compose.yml` (gerado por `scripts/gen_compose.py`) com IPs fixos, portas, DNS local, NFS e controlo de contentores via Docker socket.
9. **UX**: notificações (toasts) de eventos, indicadores de estado, mensagens claras, página de **Demonstração guiada**.

## Execução

### A) Sem Docker (Linux; PostgreSQL 14+ e Java 17 instalados)
```bash
pip install -r requirements.txt
python scripts/run_local.py        # gera certificados, inicia 5 PostgreSQL, legado, 8 nós e coordenador
# abrir http://127.0.0.1:8080   (admin / Admin#2026)
```
Se executado como root, o PostgreSQL corre como utilizador `postgres`. `PG_BIN` pode apontar para os binários.

### B) Docker Compose
```bash
sh scripts/generate_certs.sh        # só se certs/ não existir
docker compose up --build           # http://localhost:8080
```
Ligar/desligar nós actua sobre os contentores `gss-node-*` (o coordenador monta `/var/run/docker.sock`). Defina `JWT_SECRET` num `.env` para substituir o segredo de laboratório.

### Utilizadores
`admin / Admin#2026` (tudo), `operador / Operador#2026` (pagamentos), `auditor / Auditor#2026` (leitura).

## Roteiro de demonstração (tudo pela UI)
1. **Nós e failover** → *Crash* no líder de uma região → banner amarelo “node-X substituiu node-Y”, toast FAILOVER.
2. **Pagamentos** → enviar pagamento/transferência com o nó em baixo → CONCLUÍDA (ver “Nó do débito/crédito”). *Reenviar o MESMO pedido* → DUPLICADO bloqueado.
3. **Nós e failover** → *Ligar* → A SINCRONIZAR → ONLINE (ops replicadas, outbox 0).
4. **Consistência** → “Nenhuma transacção perdida ou duplicada; réplicas idênticas”.
Alternativa: **Demonstração** executa 12 pagamentos concorrentes com crash do líder a meio e depois a recuperação.

## Testes e evidências
- `PYTHONPATH=services pytest tests` — unitários (hash, JWT, FX, HMAC, topologia).
- `python scripts/selftest.py` — 21 cenários de aceitação contra a plataforma em execução (usa só a API do dashboard): pagamentos locais/2PC/FX, idempotência concorrente, saldo insuficiente, segurança, **crash do líder durante rajada de 32 pagamentos (32/32 concluídos, 0 perdidos/duplicados)**, recuperação e sincronização, falha simulada, região inteira em baixo, legado JSON/XML.
- Evidências em `docs/evidencias/`: `teste-cenarios.log`, `resultados.json` (21/21) e screenshots `01…08` (dashboard, failover, pagamento com nó em baixo, duplicado bloqueado, sincronização, consistência, registos).

## Limitações conhecidas (honestas)
- **Coordenador único** (SPOF): o seu estado está em PostgreSQL e a recuperação retoma 2PC pendentes ao reiniciar, mas não há coordenador replicado/eleição entre coordenadores.
- **Modo local**: os 8 nós têm base de dados **separada** mas partilham 1 servidor PostgreSQL por região (um cluster por região, 2 BDs). No Docker cada nó tem o seu próprio contentor PostgreSQL. A rede é loopback (latência real simulada apenas por “Latência”).
- **Replicação par-a-par de 2 nós**: síncrona “best effort” (se o par está em baixo continua em modo degradado e reconcilia depois). Sem quorum de 3 nós: uma partição de rede com o par vivo mas inacessível ao coordenador não é tratada (o coordenador é o único árbitro de líder). Uma janela de milissegundos entre commit local e envio ao par pode deixar o commit pendente até o nó voltar — o 2PC fica em `COMMITTING` e é concluído pela recuperação, sem duplicar.
- JWT **HS256 com segredo partilhado** (simples; produção usaria RS256/JWKS e rotação). Certificados de laboratório (CA própria, chaves no repositório) — não usar em produção.
- Câmbio: taxas estáticas editáveis (sem feed de mercado, sem spread/comissões).
- NFS e Docker Compose foram escritos mas **não testados neste ambiente** (sem Docker); a validação real foi feita com o supervisor local, onde o DFS é um directório POSIX (a UI indica o tipo de sistema de ficheiros).
- Reposição do laboratório exige todos os nós activos (evita ressuscitar estado antigo por anti-entropia).
- `src/`, `package.json`, etc. na pasta superior pertencem ao scaffold web original e não são usados pelo sistema.

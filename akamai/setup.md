# Preparacao do Akamai

## 1. API client dedicado (privilegio minimo)

Control Center → Identity & Access Management → API Clients → Create API client → **Advanced**:

- Nome: `siem-autoblock`
- APIs: somente **Client Lists**, acesso **READ-WRITE**
- Group: o grupo da configuracao de seguranca

Baixe a credencial e grave no servidor do orquestrador em `/opt/autoblock/.edgerc` (`chmod 600`).
O nome da secao (`[default]`, `[WAF]`...) vai em `AUTOBLOCK_EDGERC_SECTION`.

## 2. Testar a credencial

```bash
cd /opt/autoblock
./venv/bin/python akamai/test_edgegrid.py --section default
```

Esperado: `HTTP 200` e a lista de client lists da conta.

## 3. Criar a client list do autoblock

```bash
./venv/bin/python akamai/create_client_list.py --section default \
  --name AUTOBLOCK --ref-list <listId-de-uma-lista-existente>
```

O script copia `contractId` e `groupId` de uma lista existente. Rode **uma vez**: rodar de novo cria
outra lista com o mesmo nome, e o seletor da configuracao mostra as duas iguais, sem o ID.

Anote o `listId` retornado (ex.: `123456_AUTOBLOCK`) para `AUTOBLOCK_LIST_ID`.

## 4. Vincular a lista na configuracao de seguranca

1. Crie uma versao nova da configuracao a partir da que esta em Production.
2. Em **cada** politica: IP/Geo Firewall → IP Controls → **Blocked IP Client/Network Lists** → adicione a lista → acao **Deny** → Save.
3. Preencha as version notes e ative em **Staging**.
4. Valide o ciclo (ver `docs/teste-e2e.md`) e promova a versao para **Production**. Rollback: reativar a versao anterior.

Ao ativar em Production, o Akamai avisa que a client list sera ativada junto, se ainda estiver inativa nessa rede.

## 5. Redes de ativacao do orquestrador

- Enquanto a versao com a lista estiver so em Staging: `AUTOBLOCK_REDES=STAGING`.
- Depois da promocao: `AUTOBLOCK_REDES=STAGING,PRODUCTION`.

## Por que nao fazer a chamada direto pelo Workflow do Kibana?

A API do Akamai exige assinatura EdgeGrid (HMAC-SHA256 sobre timestamp, nonce, metodo, path e hash do
corpo). O passo `http` dos Workflows nao calcula essa assinatura, e o Painless nao expoe as bibliotecas
de criptografia. Por isso a chamada assinada fica no orquestrador, e o segredo do Akamai nunca e salvo
no Kibana.

## Por que bloquear no Akamai e nao no firewall de borda?

Sites atras do Akamai recebem o trafego a partir dos IPs do proprio Akamai; o firewall de borda nao ve o
IP real do atacante.

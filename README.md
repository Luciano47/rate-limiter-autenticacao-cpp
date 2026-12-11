# Rate Limiter para Autenticação (anti-brute force) — C++

Serviço local em C++17 que freia força bruta em login: a aplicação
avisa cada tentativa por UDP e recebe `ALLOW` ou `DENY`.

**Regra:** 5 falhas em 5 minutos bloqueiam o IP por 15 minutos.
Login aceito zera o contador. Nem um `success` forjado limpa o
banimento vigente.

## Compilar e rodar

```bash
g++ -O2 -std=c++17 auth_guard.cpp -o auth_guard
./auth_guard            # escuta em 127.0.0.1:9090 (UDP)
./auth_guard --teste    # simula tentativas e prova a regra
```

## Protocolo

A aplicação de login envia uma mensagem UDP por tentativa:

```
<ip> fail       tentativa recusada
<ip> success    login aceito
```

E recebe de volta `ALLOW` ou `DENY`. Exemplo com netcat:

```bash
echo "45.155.204.7 fail" | nc -u -w1 127.0.0.1 9090
```

## Segurança

Escuta **só em localhost** de propósito: quem pode falar com o
guard pode forjar tentativas (banir IP alheio ou limpar o próprio
contador). Nunca exponha a porta 9090 na rede. O mapa de IPs tem
teto e limpeza de registros vencidos contra estouro de memória.

# quaker-VPN

VPN escrita em Rust para **estudo** de túneis e criptografia.

> ⚠️ **Projeto educacional.** O protocolo e a montagem criptográfica são
> feitos à mão para aprendizado e **não foram auditados**. Não use para
> proteger tráfego real; para isso existe o WireGuard.

## Estrutura

| Crate | Papel |
|---|---|
| `quaker-core` | Protocolo puro: formato de pacotes, derivação de chaves, cifra e anti-replay. Sem I/O, testável sem rede. |
| `quaker-daemon` | Liga a interface TUN ao socket UDP. Só Linux. |

## Roadmap

1. ✅ Túnel TUN ⇄ UDP **sem criptografia**
2. ✅ ChaCha20-Poly1305 com chave pré-compartilhada + janela anti-replay
3. Handshake X25519 + HKDF (estilo Noise IK, *forward secrecy*)
4. Rekey e keepalive
5. Roteamento completo, NAT (`nftables`) e DNS
6. Daemon com IPC + CLI
7. Interface gráfica (Tauri + React)

## Formato do pacote (fase 2)

```text
| tipo (1) | índice receptor (4, LE) | contador (8, LE) | ciphertext ... | tag Poly1305 (16) |
  └──────────────── associated data (autenticado, em claro) ──┘
```

- **Chaves:** a PSK nunca cifra nada diretamente. O HKDF-SHA256 deriva uma
  chave para `client→server` e outra para `server→client`, evitando que os dois
  lados reutilizem o mesmo nonce com a mesma chave.
- **Nonce:** `4 bytes zero || contador`. O contador começa no relógio (ns), então
  reiniciar o daemon não repete nonces.
- **Anti-replay:** janela deslizante de 1984 contadores (RFC 6479), verificada
  só depois de a tag ser validada.

## Testando nas duas VMs Linux

Topologia: servidor `10.8.0.1`, cliente `10.8.0.2`, ambos falando UDP na porta 51820.

```bash
cargo build --release -p quaker-daemon
# Dá permissão só para criar/configurar interfaces, sem rodar como root.
# Repita a cada build: o binário novo perde a capability.
sudo setcap cap_net_admin=eip target/release/quaker-daemon
```

**Chave pré-compartilhada** (gere uma vez e copie a MESMA para a outra VM):

```bash
umask 077
head -c 32 /dev/urandom | base64 > quaker.key
scp quaker.key usuario@<IP_DA_OUTRA_VM>:~/quaker-VPN/
```

**Servidor** (o endereço do cliente é aprendido sozinho):

```bash
RUST_LOG=debug ./target/release/quaker-daemon --role server --key-file quaker.key --tun-addr 10.8.0.1/24
```

**Cliente** (troque pelo IP da VM servidor):

```bash
RUST_LOG=debug ./target/release/quaker-daemon --role client --key-file quaker.key   --tun-addr 10.8.0.2/24 --peer <IP_DO_SERVIDOR>:51820
```

**Validação:**

```bash
ping 10.8.0.1                                   # no cliente
sudo tcpdump -i eth0 -X udp port 51820          # em qualquer VM
```

Na fase 1 o ICMP aparecia legível no `tcpdump`; agora só o cabeçalho de 13
bytes está em claro e o resto é ruído. Experimentos que valem a pena:

- **Chave diferente** em um dos lados → `falha de autenticação` nos logs.
- **Dois servidores** com `--role server` → também falha: as chaves de
  direção não batem.
- **Replay:** capture um datagrama com `tcpdump -w` e reenvie (ex.: `tcpreplay`)
  → `pacote repetido ou antigo demais` com `RUST_LOG=debug`.

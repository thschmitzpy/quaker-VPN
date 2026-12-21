# quaker-VPN

VPN escrita em Rust para **estudo** de túneis e criptografia.

> ⚠️ **Projeto educacional.** O protocolo e a montagem criptográfica são
> feitos à mão para aprendizado e **não foram auditados**. Não use para
> proteger tráfego real; para isso existe o WireGuard.

## Estrutura

| Crate | Papel |
|---|---|
| `quaker-core` | Protocolo puro (formato de pacotes, depois cripto e handshake). Sem I/O, testável sem rede. |
| `quaker-daemon` | Liga a interface TUN ao socket UDP. Só Linux. |

## Roadmap

1. ✅ Túnel TUN ⇄ UDP **sem criptografia**
2. ChaCha20-Poly1305 com chave pré-compartilhada + janela anti-replay
3. Handshake X25519 + HKDF (estilo Noise IK, *forward secrecy*)
4. Rekey e keepalive
5. Roteamento completo, NAT (`nftables`) e DNS
6. Daemon com IPC + CLI
7. Interface gráfica (Tauri + React)

## Formato do pacote (fase 1)

```text
| tipo (1) | índice receptor (4, LE) | contador (8, LE) | pacote IP ... |
```

## Testando a fase 1 (duas VMs Linux)

Topologia: servidor `10.8.0.1`, cliente `10.8.0.2`, ambos falando UDP na porta 51820.

```bash
cargo build --release -p quaker-daemon
# Dá permissão só para criar/configurar interfaces, sem rodar como root:
sudo setcap cap_net_admin=eip target/release/quaker-daemon
```

**Servidor** (o endereço do cliente é aprendido sozinho):

```bash
RUST_LOG=debug ./quaker-daemon --tun-addr 10.8.0.1/24
```

**Cliente** (troque pelo IP da VM servidor):

```bash
RUST_LOG=debug ./quaker-daemon --tun-addr 10.8.0.2/24 --peer <IP_DO_SERVIDOR>:51820
```

**Validação:**

```bash
ping 10.8.0.1                                   # no cliente
sudo tcpdump -i eth0 -X udp port 51820          # em qualquer VM
```

No `tcpdump` dá pra ver o ICMP **em texto claro** dentro do UDP. A fase 2
existe justamente para acabar com isso.

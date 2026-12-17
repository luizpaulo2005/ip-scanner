# IP Scanner

Scanner de rede local para macOS, nativo em SwiftUI, no estilo do Advanced IP Scanner — só que minimalista e com a interface padrão da Apple (Liquid Glass).

## O que faz

- Encontra os dispositivos da rede local (ping ICMP + varredura ARP própria)
- Mostra nome, IP, fabricante e endereço MAC de cada dispositivo
- Guarda o histórico: dispositivos que saíram da rede continuam na lista como offline, com a data em que foram vistos por último
- Clique direito em um dispositivo para abrir no navegador (HTTP/HTTPS), compartilhamentos (SMB), Terminal (SSH), Compartilhamento de Tela (VNC) ou Área de Trabalho Remota (RDP, pelo Windows App), e para copiar IP/MAC
- Busca e ordenação por qualquer coluna
- Exportação para CSV

## Requisitos

- macOS 26 (Tahoe) ou mais recente — Apple Silicon ou Intel
- Para compilar: Xcode 27

## Compilar e instalar

Abra `ip-scanner.xcodeproj` no Xcode e rode com ⌘R.

Para gerar um instalador `.dmg` universal (Apple Silicon + Intel), com o atalho de arrastar para Aplicativos:

```sh
./scripts/make-dmg.sh
```

O arquivo sai em `build/IP Scanner.dmg`.

O app é assinado localmente (sem Apple Developer ID). Em outro Mac, na primeira vez, o macOS bloqueia a abertura: libere em **Ajustes do Sistema → Privacidade e Segurança → Abrir Mesmo Assim**.

## Permissões

**Rede Local** — o macOS pede na primeira varredura. É necessária para o ping e para a busca de nomes.

**Acesso à placa de rede (MAC e fabricante)** — a partir do macOS 27, a tabela ARP do sistema e o MAC das interfaces ficam ocultos para apps sem um entitlement restrito da Apple. Por isso o IP Scanner faz a própria varredura ARP via BPF (`/dev/bpf*`), o mesmo mecanismo do Wireshark.

Na primeira execução, o botão **Mostrar MAC** pede a senha de administrador uma única vez e instala um LaunchDaemon (`/Library/LaunchDaemons/com.luizp.ipscanner.bpf.plist`) que, a cada boot, libera o `/dev/bpf*` para o grupo `admin` — o mesmo que o ChmodBPF do Wireshark faz.

Isso significa que qualquer programa rodando como usuário administrador pode capturar tráfego de rede. Para desfazer:

```sh
sudo launchctl bootout system/com.luizp.ipscanner.bpf
sudo rm /Library/LaunchDaemons/com.luizp.ipscanner.bpf.plist
```

Sem essa permissão o app continua funcionando, mas sem MAC e fabricante, e encontra apenas os dispositivos que respondem a ping.

## Como funciona

| Informação | Origem |
|---|---|
| Dispositivos ativos | Ping ICMP (sem root) + pedidos ARP enviados via BPF |
| MAC | Respostas ARP capturadas via BPF |
| MAC do próprio Mac | SystemConfiguration |
| Nome | Bonjour/mDNS (Apple, impressoras, Linux) → NetBIOS (Windows, NAS) → DNS reverso |
| Fabricante | Prefixo OUI do MAC (`ip-scanner/oui.tsv`) |

O histórico fica salvo nas preferências do app (UserDefaults).

## Estrutura

```
ip-scanner/
├── IPScannerApp.swift     # app, menus
├── ContentView.swift      # tabela, toolbar, ações do clique direito
├── NetworkScanner.swift   # estado da varredura, histórico, exportação CSV
├── Net.swift              # ping, nomes (mDNS/NetBIOS/DNS), fabricante, faixa de IP
├── ARPScan.swift          # varredura ARP via BPF e instalação do acesso ao /dev/bpf
├── oui.tsv                # tabela de fabricantes por prefixo de MAC
└── AppIcon.icon           # ícone (Icon Composer)
scripts/make-dmg.sh        # build universal + .dmg
```

## Créditos

A tabela de fabricantes (`oui.tsv`) foi gerada a partir do arquivo [`manuf`](https://www.wireshark.org/download/automated/data/manuf) publicado pelo projeto Wireshark, que por sua vez deriva do registro público OUI do IEEE.

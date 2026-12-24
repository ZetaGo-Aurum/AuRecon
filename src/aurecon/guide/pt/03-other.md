# WiFi, redes, pessoas e arquivos

## WiFi

```
aurecon wifi
aurecon wifi --ssid "My network"
```

Lista as redes ao seu redor com sinal, canal, fabricante e proteção, e avisa sobre redes
abertas, WEP, WPA, WPS e canais lotados. O AuRecon só escuta. Não entra em redes, não
desconecta ninguém nem captura senhas.

- **Linux**: execute com `sudo` para uma varredura nova; sem ele você vê a última do sistema.
- **Windows**: usa a varredura do próprio sistema. A localização precisa estar ligada.
- **macOS**: os nomes das redes ficam ocultos até o seu terminal ter acesso à localização.
- **Android**: `pkg install termux-api`, mais o app Termux:API do F-Droid, com a localização
  ligada. iPhones não deixam nenhum app procurar redes WiFi.

## A sua própria rede

```
aurecon lan
```

Mostra as suas interfaces, o gateway e os dispositivos que dividem a sua rede, com fabricante,
nome e portas abertas. Pergunta toda vez, porque a rede de hoje pode não ser a sua.

## Endereços e operadores

```
aurecon 8.8.8.8            # titular, lugar, portas abertas, sites
aurecon 192.168.1.0/24     # hosts ativos em uma faixa
aurecon AS15169            # redes e vizinhos de um operador
aurecon 3c:5a:b4:01:02:03  # fabricante de um dispositivo
```

## Números de telefone

```
aurecon +6281234567890
aurecon phone 0812-3456-7890
```

Diz país, região, operadora, tipo de linha e fuso horário, e dá links para uma busca manual.
Para números sem código de país: `aurecon config set region ID`.

Um número não revela de quem é nem onde está o telefone. Ferramentas que prometem a posição ao
vivo só com o número não dizem a verdade.

## Endereços de e-mail

```
aurecon name@example.com
```

Verifica se o domínio aceita e-mail e quão bem está protegido contra falsificação, se o
endereço é descartável, que perfis públicos ele tem e em quais vazamentos conhecidos aparece.
Só os nomes dos vazamentos são mostrados, nunca o que vazou.

## Nomes de usuário

```
aurecon @username
```

Procura perfis públicos com esse nome em 90 sites. O mesmo nome não precisa ser a mesma pessoa.

## Arquivos

```
aurecon photo.jpg
```

Mostra o que se esconde em fotos, PDFs, documentos de escritório, arquivos compactados e
programas: autor, câmera, lugar, software, endereços, chaves. O arquivo não sai da sua máquina.

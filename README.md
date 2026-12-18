# Uma proposta de KEM pós-quântica combinada
HQC + ML-KEM


## Ensaio parcial

Em Linux com GCC, cabeçalhos de desenvolvimento do OpenSSL 3.5 e Python 3, execute os comandos abaixo em uma cópia da pasta.

~~~sh
gcc -O3 ensaio.c -lcrypto -o ensaio
./ensaio > novas.csv 2> novos-vetores.txt
diff vetores.txt novos-vetores.txt
python3 resumo.py
~~~

Não defina NDEBUG. As chamadas de teste são executadas dentro de assert. O programa resumo.py lê medidas.csv. Substitua esse nome por novas.csv para analisar a repetição. As cinco linhas por perfil informam quartis inclusivos em microssegundos na ordem das colunas numéricas da Tabela IV. Os perfis 1, 3 e 5 correspondem a 01, 03 e 05.

O ensaio mede ML-KEM e três chamadas KMAC256 seguidas de XOR. A PSK e o segredo HQC são sintéticos. Os campos públicos HQC são nulos. O programa não implementa HQC nem o protocolo de quatro mensagens e não serve como biblioteca criptográfica. Os vetores de teste isolados usam 02, o octeto do perfil, 96 bytes nulos e tantos zeros adicionais quanto o valor da coluna Ambos da Tabela III menos 226 bytes. Os três segredos de teste são os bytes de 0 a 31, 32 a 63 e 64 a 95, respectivamente. No ensaio cronometrado, as chaves públicas ML-KEM, os criptogramas ML-KEM e os segredos ML-KEM passam a ser reais.

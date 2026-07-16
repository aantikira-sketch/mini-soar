Pourquoi normaliser attempts : sans normalisation, une alerte avec 500 tentatives écraserait totalement le score AbuseIPDB dans le calcul. Le plafond à 50 tentatives = score max évite ça
Pourquoi Tor est un facteur binaire (0 ou 100) et pas graduel : la présence sur le réseau Tor est un signal fort en soi, pas une question de degré
Limite assumée à mentionner dans ton rapport : ce scoring est volontairement simple (linéaire, pondérations fixes) — tu peux noter en perspective d'amélioration qu'un vrai SOAR utiliserait du machine learning ou des règles plus dynamiques


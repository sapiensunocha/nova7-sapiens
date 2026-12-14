# False Positive / False Negative Analysis — GradientBoosting

**CV strategy**: LOCO-CV (OOF predictions at threshold=0.5)
**FP total**: 8  **FN total**: 6

## False Positives by Land Cover

| Land Cover | Count |
|-----------|-------|
| desert_sand | 2 |
| tropical_forest | 2 |
| urban | 2 |
| agriculture | 1 |
| grassland | 1 |

## Top False Positives

| Name | Country | Land Cover | Predicted Prob |
|------|---------|-----------|----------------|
| Central Sahara Sand Sea (Erg) | Algeria | desert_sand | 1.0 |
| Borneo Interior Rainforest | Malaysia / Indonesia | tropical_forest | 1.0 |
| Iowa Corn Belt | United States of America | agriculture | 1.0 |
| Nairobi City Centre | Kenya | urban | 1.0 |
| Namib Sand Sea | Namibia | desert_sand | 0.999 |
| Kinshasa Urban Core | Democratic Republic of Congo | urban | 0.999 |
| Karoo Basin, South Africa | South Africa | grassland | 0.999 |
| Congo Basin Deep Forest | Democratic Republic of Congo | tropical_forest | 0.985 |

## Top False Negatives (missed mines)

| Name | Country | Commodity | Predicted Prob | Confidence |
|------|---------|----------|----------------|------------|
| Olympic Dam IOCG | Australia | copper/uranium/gold | 0.003 | 36.0 |
| Atacama Salar Lithium Brine | Chile | lithium | 0.005 | 27.0 |
| Norilsk Ni-Cu-PGE | Russia | nickel/copper/PGE | 0.057 | 44.0 |
| Boddington Gold-Copper Mine | Australia | gold/copper | 0.118 | 75.0 |
| Lueshe Niobium-REE | Democratic Republic of Congo | niobium/REE | 0.201 | 19.0 |
| Aktogay Porphyry Copper | Kazakhstan | copper | 0.389 | 33.0 |

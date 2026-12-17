# False Positive / False Negative Analysis — Ensemble_Top3

**CV strategy**: LOCO-CV (OOF predictions at threshold=0.5)
**FP total**: 12  **FN total**: 112

## False Positives by Land Cover

| Land Cover | Count |
|-----------|-------|
| tropical_forest | 4 |
| temperate_forest | 3 |
| grassland | 2 |
| desert_sand | 2 |
| water | 1 |

## Top False Positives

| Name | Country | Land Cover | Predicted Prob |
|------|---------|-----------|----------------|
| Myanmar Interior Forest | Myanmar | tropical_forest | 0.988 |
| New Guinea Highland Forest | Papua New Guinea | tropical_forest | 0.875 |
| Appalachian Shale | United States | temperate_forest | 0.833 |
| Guinea Rainforest | Guinea | tropical_forest | 0.776 |
| Gobi Desert Mongolia | Mongolia | desert_sand | 0.744 |
| Siberian Taiga | Russia | temperate_forest | 0.743 |
| Cerrado Barren Brazil | Brazil | grassland | 0.644 |
| Sumatra Interior Forest | Indonesia | tropical_forest | 0.615 |
| Scandinavian Forest Barren | Sweden | temperate_forest | 0.596 |
| Lake Victoria Centre | Uganda/Kenya/Tanzania | water | 0.589 |

## Top False Negatives (missed mines)

| Name | Country | Commodity | Predicted Prob | Confidence |
|------|---------|----------|----------------|------------|
| Uludag Mine | Turkey | tin_tungsten | 0.06 | 31.0 |
| Ghorabi Iron Mine | Egypt | iron | 0.085 | 31.0 |
| Aokam Thai Ltd | Thailand | tin_tungsten | 0.132 | 56.0 |
| Degana Deposit | India | tin_tungsten | 0.198 | 62.0 |
| Vihanti | Finland | zinc_lead | 0.2 | 27.0 |
| Saxberget Mine | Sweden | zinc_lead | 0.203 | 25.0 |
| Hitura Nickel Deposit | Finland | nickel | 0.205 | 41.0 |
| St. Helena Mines | South Africa | gold | 0.212 | 68.0 |
| Gumgaon | India | manganese | 0.22 | 12.0 |
| Beldongri | India | manganese | 0.228 | 42.0 |

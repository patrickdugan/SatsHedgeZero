# Signed market replay

The trace uses seven signed Standard-tier intents, two BIP340-signed marks, two receipt gateways, four accounts, a 25 ms logical window and the existing zero Standard tariff. Three asks include one better price and two equal prices with different admission order. A competing take and cancel target the best price in the same window. A final take has a one-microsecond mark-age limit. The same signed intents and receipts enter each arm.

| Schedule | Included intents | Fills | Successful cancels | Stale-mark rejections | Checked price-time violations |
| --- | ---: | ---: | ---: | ---: | ---: |
| Immediate FIFO | 7 | 2 | 0 | 1 | 0 |
| Existing due cancel priority | 7 | 2 | 1 | 1 | 0 |
| Mandatory certified windows | 7 | 2 | 1 | 1 | 0 |

Immediate FIFO filled at USD 99,990 and USD 100,000. The other arms cancelled the USD 99,990 ask before matching and filled the USD 100,000 asks in price-time order. The next signed mark was USD 100,500, giving seller markouts of USD −510 and −500 for immediate FIFO and USD −500 on both other fills. All fees were zero in this trace. [Raw execution outcomes](receipts/signed-market.jsonl)

This trace isolates scheduling and market state. It is too small to estimate realized spread, tier latency, adversarial order-flow effects, or a candidate fee or post-only policy. The benchmark makes no inference from unsigned or omitted traffic and provides no slashing rule. Native transport evidence and timeouts are reported separately.

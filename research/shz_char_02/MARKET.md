# Signed market replay

The trace uses seven signed Standard-tier intents, two BIP340-signed marks, two receipt gateways, four accounts, a 25 ms logical window and the existing zero Standard tariff. Three asks include one better price and two equal prices with different admission order. A competing take and cancel target the best price in the same window. A final take has a one-microsecond mark-age limit. The same signed intents and receipts enter each arm.

| Schedule | Included intents | Fills | Successful cancels | Stale-mark rejections | Checked price-time violations |
| --- | ---: | ---: | ---: | ---: | ---: |
| Immediate FIFO | 7 | 2 | 0 | 1 | 0 |
| Existing due cancel priority | 7 | 2 | 1 | 1 | 0 |
| Mandatory certified windows | 7 | 2 | 1 | 1 | 0 |

Immediate FIFO filled at USD 99,990 and USD 100,000. The other arms cancelled the USD 99,990 ask before matching and filled the USD 100,000 asks in price-time order. The next signed mark was USD 100,500, giving seller markouts of USD −510 and −500 for immediate FIFO and USD −500 on both other fills. All fees were zero in this trace. [Raw execution outcomes](receipts/signed-market.jsonl)

The isolated candidate tariff uses a fresh policy with charges of 25 ppm maker and 50 ppm taker. Traders sign the new tariff version and fee caps before replay. At the same execution price and quantity, measured fees were zero with the current tariff and 25 and 50 satoshis with the candidate tariff. A shadow post-only check flagged one signed crossing limit post in both runs. The current router accepted that post in both runs. [Candidate and shadow-control outcomes](receipts/signed-market-variants.jsonl)

The traces isolate scheduling and market state. They are too small to estimate market-wide realized spread, cross-tier latency, or adversarial order-flow effects. They provide no slashing rule and draw no inference from unsigned or omitted traffic. Native transport evidence and timeouts are reported separately.

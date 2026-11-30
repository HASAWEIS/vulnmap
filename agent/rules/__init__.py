"""静态规则表（单一权威口径）。

本包只放"表"与"从表派生的小纯函数"，不放扫描逻辑：
扫描实现留在 `agent.discovery.callsites`（Discovery 线）与
`agent.stages.locate`（平台线），两边从同一张表读数，避免维护两份危险符号。
"""
from .dangerous import (CWE_OF, DANGEROUS, TABLE_VERSION, category_of, cwe_of,
                        weight_of)

__all__ = ["CWE_OF", "DANGEROUS", "TABLE_VERSION", "category_of", "cwe_of",
           "weight_of"]

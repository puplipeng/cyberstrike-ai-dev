# 被动资产交叉收纳与评估优先级

此工具读取用户提供的 FOFA CSV，通过本地平台的信息收集接口补充官方 Quake 元数据，然后按公司归入项目。不会访问目标站点、执行扫描、验证凭据、调用模型或推送 GitHub。

## 执行顺序

使用 Python 3.10+，无第三方依赖。每次工作使用新的、位于代码仓外的输出目录。登录密码在终端交互输入，不写入脚本或日志。

```text
python scripts/asset_inventory/inventory.py snapshot --csv <输入CSV> --out <仓外数据目录>
python scripts/asset_inventory/inventory.py collect --out <仓外数据目录> --per-root 100
python scripts/asset_inventory/inventory.py assemble --out <仓外数据目录>
python scripts/asset_inventory/inventory.py apply --out <仓外数据目录>
```

必须先检查 `summary.json`、`csv-issues.json`、`ownership-conflicts.json` 和 `fanout-clusters.json`。采集只允许当前配置指向 Quake 官方接口。大范围查询默认每个主域名取 100 条，在 `quake-index.json` 保留总量、返回量与覆盖状态。不会自动穷尽数百万条客户租户索引。

`snapshot` 保存原项目及资产元数据；`evidence.jsonl` 保存逐条观测和多个 IP；`merged.json` 是平台入库视图。平台只接受域名、端口、协议组成的服务键，因此不得按 IP 或顶级域名把多个服务强行合并。旧资产协议不明时保留原键和 ID，不用新协议替换旧键。未知协议与已知协议可能作为待复核的两个服务并存。

导入按 500 条提交事务并保存回执。输入指纹变化时拒绝按旧行号续跑，避免漏记录；需要重新分析则使用新目录和新的平台快照。同一输入完成后再次 `apply` 只核对数据和更新项目汇总。

## 优先级与限制

优先级表示评估顺序，与漏洞严重性、业务重要性独立。规则是可解释的候选分级，不表示已证明有漏洞。

- P1：测试、预发布、供应商、合作方等边缘业务候选，或近 30 天有索引观测的非核心业务；同域名优先一个 Web 入口。
- P2：用途未明确的常规业务和同站补充服务。
- P3：静态/CDN、WAF/默认错误页面、客户租户候选、仅端口线索；同后缀同 IP 出现 30 个以上域名也标记为疑似泛解析或探测噪声。共享基础设施可产生相同现象，不能据此删除或断言泛解析。
- P4：主域名/官网、账号/支付/SSO 等核心候选、平台停用记录、超过一年未获索引观测的记录。核心后置是用户指定顺序，不表示其不重要或低风险。

CSV 采集时间是导出时间，平台首次发现时间是本地入库时间，都不能作为实际资产上线时间。Quake 时间表示索引观测时间，不表示新上线。没有可信时间的记录保持“时间未知”，不推测新旧。导出时间晚于当前时钟时同样不用于新鲜度评分。

公司归属依据 CSV 声明的主域名和严格后缀匹配；共享 IP、证书或页面提及某公司不单独用于归属。客户租户的实际所有者需要另行核实。非标准主机名保留待复核，不让服务端静默清空域名并按 IP 错误合并。

页面采用现有资产标签实现服务端筛选，不是仅排序当前一页。资产库顶部提供 P1–P4 快捷筛选、行内标记、详情理由和可折叠公司地图。地图从已认证项目事实接口读取快照，不将企业资产数据写入公开静态文件。新资产后续不会自动继承本轮标签，应重新运行分级；未分级会明确显示。

## 验证

```text
python -m unittest discover -s scripts/asset_inventory -v
node --test web/static/js/asset-external-link.test.cjs web/static/js/asset-scan-hitl.test.cjs web/static/js/asset-monitor.test.cjs
```

入库后应逐公司比较总数、P1–P4 数量，检查原资产 ID、扫描关联、状态和手工标签没有丢失。`verification.json` 保存比对结果，不能仅凭导入接口成功即宣布完成。

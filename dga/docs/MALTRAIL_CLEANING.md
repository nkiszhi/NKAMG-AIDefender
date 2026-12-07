# Maltrail 域名候选清洗

`scripts/clean_maltrail_domains.py` 用于把指定 Maltrail 日快照中的 URL/主机名筛成域名候选，支持指定输入、输出与日期范围。清洗结果是待审查候选，不自动构成恶意/良性训练标签。

运行参数请查看：

```bash
python scripts/clean_maltrail_domains.py --help
```

原始数据和输出应放在项目目录外；不要把采集数据、训练样本或生成结果提交到代码仓库。清洗规则、标签边界及数据来源许可须在实际训练前复核。

# 报告、历史和脚本

## 报告

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # 最近一次扫描的报告
aurecon report 3f9a -o report.html --open
```

| 扩展名 | 用途 |
|---|---|
| `.html` | 给人看：一个文件，带有树、地图和筛选，任何浏览器都能离线打开 |
| `.md`, `.txt` | 笔记、工单、邮件 |
| `.csv` | 电子表格 |
| `.sarif` | GitHub 代码扫描和其他开发者工具 |
| `.json`, `.jsonl` | 程序 |

多个目标会生成多个文件：`report-example.com.html` 等。

## 回顾

```
aurecon scans                # 所有扫描
aurecon scans example.com
aurecon show                 # 最近一次
aurecon show 3f9a --all      # 整棵树；编号的开头就够了
aurecon show -k endpoint     # 只看一种内容
aurecon diff                 # 与上一次扫描相比的变化
aurecon scans --delete 3f9a
```

## 供其他工具使用的值

`--print` 每行写出一个值，除此之外什么都没有：

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` 表示有应答的网站。`--json` 在事件发生时立即输出，每行一个 JSON 对象。

## 在流水线中

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` 表示您获准测试该目标，因此不会再询问。退出码如下：

| 代码 | 含义 |
|---|---|
| 0 | 完成 |
| 1 | 失败 |
| 2 | 命令用法错误，或列表中有不是目标的内容；其余目标照常扫描 |
| 3 | 有一项发现达到或超过 `--fail-on` 的严重程度 |
| 130 | 用 Ctrl+C 停止；此前找到的内容会保留 |

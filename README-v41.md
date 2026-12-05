# my-cf-auto v4.1（2026-11-30，替代 v4 包，用这个）

在 v4 基础上优化了四处，本地实测（2026-11-30 22:06）全部跑通：

1. **多源拉取**（v4 已有）：SG 接了 LancelotRar + bestcf 三个 SG 列表，
   实测 49 条 SG，全量 69 条（49 SG + 20 US 上限），top20 全 SG。
2. **自扫兜底**（v4 已有）：SG 少于 15 条时自己扫 Cloudflare IP 段，
   实测 3000 个候选找出 23 个 SG；再不行还有内置 24 个静态 SG IP。
3. **存活+延迟排序**（v4.1 新增）：最终 SG 列表和美国 top20 都会
   实测连通性，死 IP 剔除、按延迟排序。延迟是在 GitHub 机器上测的，
   排序只作参考，最终还是 edgetunnel 和你客户端测速说了算。
4. **小步补扫+重试**（v4.1 新增）：每次运行都会轻扫三个 SG 段
   （768 个 IP）补新鲜 SG；拉取失败自动重试 3 次；美国全量列表
   上限 200 条，文件更轻。

## 上传（只换一个文件）

1. 解压本包，把 `update.py` 传到 GitHub 仓库 `moonbbin/jd` 根目录，
   覆盖旧的同名文件。`.github/workflows/update.yml` 不用改。
2. 去仓库 Actions 页手动跑一次 `Update CF IP lists (US + SG+US)`。
3. 跑完打开 `best-cf-sg-us.txt` 的 raw 链接看头行：
   应该是约 69 条（49 SG + 20 US），不再是 396 条。
4. 然后把 edgetunnel 自定义优选换成 top20 链接（或全量链接，
   现在全量也只有 69 条了），开始优选、保存。

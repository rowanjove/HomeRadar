# HomeRadar 发布验证

在 Linux 源码包或 Git 仓库根目录运行以下检查。运行包只含预构建前端和运行时工具。

```sh
python3 tools/build.py
python3 -m unittest discover -s tests
python3 tools/privacy_check.py
python3 tools/package.py
(cd release && sha256sum -c SHA256SUMS)
```

浏览器回归需要 Node.js、playwright-core 和本机 Chromium。先启动 `python3 tools/mock_server.py`，只对演示服务执行以下命令，测试会修改模拟记录。

```sh
export HOMENODE_URL=http://127.0.0.1:8180
export HOMENODE_MOCK=1
export CHROMIUM_PATH=/usr/bin/chromium
node tests/management.mjs
node tests/management_layout.mjs
node tests/browser.mjs
node tests/activity_refresh.mjs
```

发布前检查 Git 文件清单、解压后的两个 ZIP 和截图内容。在独立状态目录验证 Linux 节点可启动、静态文件可加载且未授权写入被拒绝。模拟测试无法验证真实路由器、第三方账户和特权系统服务。

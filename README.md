> [!IMPORTANT]
> 本项目与红果短剧及其运营方无任何关联，仅供学习交流，内容版权归原平台所有。

<div align="center">

<img src="docs/icon.png" width="128" alt="ZeroPlayer" />

# ZeroPlayer

**为短剧而生的原生桌面播放器**

流媒体式的浏览体验 · 无缝连播 · 官方弹幕

[![Release](https://img.shields.io/github/v/release/Cornelius798/ZeroPlayer?color=e50914)](https://github.com/Cornelius798/ZeroPlayer/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)](#安装)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

</div>

## 特性

- **原生界面**：不是套壳网页，界面由原生 UI 绘制，启动快、占用低
- **流媒体式浏览**：轮播大图、海报行、真人剧 / 漫剧 / AI 剧分类与题材筛选、热播榜单
- **无缝连播**：提前载入下一集，切集零黑屏；支持自动连播与续播进度
- **官方弹幕**：弹幕悬浮于画面之上，支持表情
- **系列剧**：自动找齐一部剧的所有季，一键追整个系列
- **观看记录与我的片单**：随时继续观看，收藏想看的剧
- **称手的播放器**：清晰度选择、倍速、长按 2 倍速、全屏，全套键盘快捷键
- **精简模式**：一键切成只剩播放器的独立播放页，视频铺满窗口、窗口跟视频比例走、可置顶悬浮；选集在画面右侧展开，窗口随之加宽，画面不被遮住
- **离线缓存**：片库与封面本地缓存，视频缓存大小可调

## 精简模式

播放时按 `P` 或点播放器的精简模式按钮，主窗口只剩播放器：视频铺满整个窗口，窗口跟着视频比例走，可拖动、拉大拉小、置顶悬浮在其它窗口上；点 X、返回按钮或按 `Esc` / `P` 回主界面，不关软件。

点标题栏的“选集”，在播放画面右侧展开选集面板（也可切换到系列剧），窗口随之加宽，画面本身大小不变、什么都不遮；点哪集就在精简模式里接着播，面板自动收起、窗口缩回去；再点“选集”、点面板右上角的 ×、按 `Esc` / `P` 或点返回，都是先收起面板，再按一次才回主界面。

## 安装

从 [Releases](https://github.com/Cornelius798/ZeroPlayer/releases/latest) 下载对应平台的安装包：

| 平台 | 安装包 |
| --- | --- |
| Windows（x64 / ARM64） | `ZeroPlayer-setup-*.exe`（安装包） / `ZeroPlayer-portable-*.zip`（便携版，解压即用） |
| macOS（Apple 芯片 / Intel） | `.dmg`，临时签名、未公证：第一次打开右键点“打开”，或去系统设置 → 隐私与安全性点“仍要打开” |
| Linux（x64 / ARM64） | `.deb` 或 `.tar.gz` |

## 快捷键

| 按键 | 操作 | 按键 | 操作 |
| --- | --- | --- | --- |
| `Space` | 播放 / 暂停（长按 2 倍速） | `F` | 全屏 |
| `←` `→` | 后退 / 快进 5 秒（长按 `→` 2 倍速） | `D` | 弹幕开关 |
| `Shift` + `←` `→` | 上一集 / 下一集 | `M` | 静音 |
| `↑` `↓` | 音量 | `[` `]` / `\` | 减速 / 加速 / 恢复 1x |
| `P` | 精简模式 | `Esc` | 关闭选集面板 / 退出精简模式或全屏 |

## 从源码构建

需要 [Go](https://go.dev) 1.27+ 和 [Bun](https://bun.sh)。

```bash
bun install
bun run dev     # 开发模式
bun run build   # 打包到 build/
```

基于 [MyGo](https://github.com/egoist/mygo) 构建：界面全部是原生 UI，只有视频画面在 WebView 中播放。

## 相关项目

- [smovie](https://github.com/ZainCheung/smovie) —— 上游，ZeroPlayer 从它 fork 出来
- [jackotom/hongguo-drama](https://github.com/jackotom/hongguo-drama) —— 同类红果桌面客户端（Electron，三源：红果、喜番、河马）

## 许可证

[GPL-3.0](LICENSE)

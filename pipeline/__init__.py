#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""分层安全测试流水线：L0 侦查 → L1 计划 → L2 执行 ⇄ L2.5 进阶 → L4 人审 → L5 报告。

各层为独立 CLI 子命令（见 run.py），仅通过 <rundir> 下的 JSON 文件通信。
各模块在文件头自行引导 sys.path，本文件不做初始化。
"""

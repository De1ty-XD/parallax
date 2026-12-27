#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Engagement 跨作业持久数据层：job / asset / finding / edge。
finding 的 status（账本轴）与 verdict（真实性轴）物理分离；evidence_ref 只存指针不复制原文。
导入本包及子模块不做任何 I/O，首次 connect() 时懒创建；仅导出子模块以避免遮蔽同名函数。
"""

from . import assets, brief, db, edges, findings, jobs

__all__ = ["db", "jobs", "assets", "findings", "edges", "brief"]

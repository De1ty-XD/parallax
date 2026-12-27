#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kb/eval_retrieval.py doc_id 评测判据的单元测试。

运行：
  python3 kb/test_eval_retrieval.py -v
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import eval_retrieval as E  # noqa: E402

BIGQUERY = "knowledge/payloads-all-the-things/SQL Injection/BigQuery Injection.md"
MYSQL = "knowledge/payloads-all-the-things/SQL Injection/MySQL Injection.md"
SQLI_README = "knowledge/payloads-all-the-things/SQL Injection/README.md"
WSTG_SQLI = ("knowledge/owasp-wstg/stable/4-Web_Application_Security_Testing/"
             "07-Input_Validation_Testing/05-Testing_for_SQL_Injection.md")


class DocIdCriterionTest(unittest.TestCase):
    def setUp(self):
        self._orig = E._DOC_MAP
        E._DOC_MAP = {
            "c_bq": BIGQUERY,
            "c_mysql": MYSQL,
            "c_readme": SQLI_README,
            "c_wstg": WSTG_SQLI,
            "c_t": "T1550.002",
        }

    def tearDown(self):
        E._DOC_MAP = self._orig

    def test_exact_doc_id_only(self):
        self.assertTrue(E.matches(WSTG_SQLI, WSTG_SQLI))
        self.assertFalse(E.matches(BIGQUERY, SQLI_README))
        self.assertFalse(E.matches(MYSQL, SQLI_README))
        # 前缀必须显式以 "/" 结尾；文件路径本身不能用前缀蒙混
        self.assertFalse(E.matches(BIGQUERY, "knowledge/payloads-all-the-things/SQL Injection"))
        self.assertFalse(E.matches(WSTG_SQLI, WSTG_SQLI[:-3]))

    def test_directory_prefix_is_explicit(self):
        self.assertTrue(E.matches(BIGQUERY, "knowledge/payloads-all-the-things/SQL Injection/"))
        self.assertFalse(E.matches(BIGQUERY, "knowledge/payloads-all-the-things/SQL/"))

    def test_technique_id_exact(self):
        self.assertTrue(E.matches("T1550.002", "T1550.002"))
        self.assertFalse(E.matches("T1550.002", "T1550"))
        self.assertFalse(E.matches("T1550.002", "T1550.0021"))

    def test_bigquery_does_not_satisfy_generic_sqli(self):
        """top-5 仅包含数据库专属篇时必须判 miss。"""
        items = [{"chunk_id": "c_bq"}, {"chunk_id": "c_mysql"}]
        self.assertEqual(E.hit_rank(items, E.GOLDEN[0]["expect"]), (None, None))

    def test_generic_sqli_hits_canonical_doc(self):
        items = [{"chunk_id": "c_bq"}, {"chunk_id": "c_mysql"},
                 {"chunk_id": "c_wstg"}, {"chunk_id": "c_readme"}]
        rank, doc = E.hit_rank(items, E.GOLDEN[0]["expect"])
        self.assertEqual((rank, doc), (3, WSTG_SQLI))

    def test_golden_does_not_use_broad_sqli_prefix(self):
        """golden 不应把整个 SQL Injection/ 目录作为宽前缀期望。"""
        for e in E.GOLDEN[0]["expect"]:
            self.assertFalse(e.endswith("/"), e)
            self.assertFalse(E.matches(BIGQUERY, e), e)
            self.assertFalse(E.matches(MYSQL, e), e)

    def test_summarize(self):
        rows = [{"rank": 1}, {"rank": None}, {"rank": 3}]
        r5, r1, mrr = E.summarize(rows)
        self.assertAlmostEqual(r5, 2 / 3)
        self.assertAlmostEqual(r1, 1 / 3)
        self.assertAlmostEqual(mrr, (1 + 1 / 3) / 3)


class GoldenTableTest(unittest.TestCase):
    def test_30_queries(self):
        self.assertEqual(len(E.GOLDEN), 30)

    def test_each_entry_has_required_fields(self):
        for i, g in enumerate(E.GOLDEN, 1):
            self.assertTrue(g["q"], i)
            self.assertTrue(g["expect"], i)
            self.assertIn(g["basis"], ("objective", "judgment"), i)
            self.assertIsInstance(g["no_unique"], bool, i)
            self.assertTrue(g["why"], i)

    def test_expected_doc_ids_exist_in_sqlite(self):
        E.validate_golden()  # 不存在/写错会 SystemExit


if __name__ == "__main__":
    unittest.main()

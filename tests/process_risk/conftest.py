"""conftest — 为 process-risk 测试设置 sys.path"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "process-risk"))

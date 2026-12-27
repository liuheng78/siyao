"""pytest 全局配置：在导入 broker 之前把数据目录/端口指到临时位置。

conftest 先于任何测试模块被 pytest 加载，此处的 os.environ 设置保证
broker.config（import 期读环境变量）拿到隔离配置。
"""
import os
import socket
import tempfile
from pathlib import Path

# 数据目录：会话级临时目录
_DATA = Path(tempfile.mkdtemp(prefix="broker-test-"))
os.environ["BROKER_DATA"] = str(_DATA)
os.environ["BW_ADAPTER"] = "mock"
os.environ["PUBLIC_HOST"] = "siyao.example.com"
os.environ["RP_ID"] = "localhost"


def _free_port() -> str:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return str(port)


os.environ["AGENT_PORT"] = _free_port()
os.environ["BROWSER_PORT"] = _free_port()
os.environ["ADMIN_COOKIE_SECURE"] = "0"  # TestClient 走 http://testserver，Secure cookie 不会被回发
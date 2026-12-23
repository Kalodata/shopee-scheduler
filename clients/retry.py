"""传输层重试：连接失败/超时最多重连 3 次，仍失败由任务标记失败并跳到下一项。"""
import time

from loguru import logger
from tlslite.errors import TLSError

from clients.tcp.session import ProtocolError, SessionError

# ConnectionError/TimeoutError/ssl.SSLError/RustTlsError 都属于 OSError；握手告警由 TLSError 覆盖。
# ProtocolError 表示帧协议不合规或未实现形态，重发无意义，直接上抛。
RETRYABLE_ERRORS = (OSError, EOFError, SessionError, TLSError)


def retry_call(label: str, call, *, attempts: int = 3, pause: float = 1.0):
    """执行一次网络步骤；只重试传输异常，业务或协议异常直接向上抛出。"""
    for attempt in range(1, attempts + 1):
        try:
            return call()
        except ProtocolError:
            raise
        except RETRYABLE_ERRORS as error:
            if attempt >= attempts:
                logger.error("[network] {} 连续 {} 次失败，放弃本项：{}", label, attempts, error)
                raise
            logger.warning("[network] {} 第 {}/{} 次失败：{}；{} 秒后重连",
                           label, attempt, attempts, error, pause)
            time.sleep(pause)

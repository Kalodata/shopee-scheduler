import logging
import os
import sys
from logging.handlers import TimedRotatingFileHandler

import colorama
from colorama import Fore, Style

# 初始化 colorama
colorama.init(autoreset=True)

# 服务名称和日志路径配置（与logback保持一致）
SERVICE_NAME = "api"
LOG_PATH = f"./logs/{SERVICE_NAME}" if sys.platform.startswith('win') else f"../logs/{SERVICE_NAME}"

# 创建日志目录
os.makedirs(LOG_PATH, exist_ok=True)
# os.makedirs(os.path.join(LOG_PATH, "debug"), exist_ok=True)
# os.makedirs(os.path.join(LOG_PATH, "info"), exist_ok=True)
# os.makedirs(os.path.join(LOG_PATH, "error"), exist_ok=True)
# os.makedirs(os.path.join(LOG_PATH, "warning"), exist_ok=True)

# 日志格式模式（与logback完全一致）
# LOG_PATTERN = f"%(asctime)s [{os.getpid()}] %(levelname)-5s %(filename)s:%(funcName)s:%(lineno)d - %(message)s"
LOG_PATTERN = f"%(asctime)s [%(levelname)s] %(filename)s:%(funcName)s:%(lineno)d - %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S.%f"[:-3]  # 精确到毫秒

# 设置第三方库的日志级别
logging.getLogger("httpcore").setLevel(logging.INFO)
logging.getLogger("httpx").setLevel(logging.INFO)


class SizeAndTimeBasedRotatingFileHandler(TimedRotatingFileHandler):
    """模拟logback的SizeAndTimeBasedRollingPolicy"""

    def __init__(self, filename, when='midnight', interval=1, backupCount=30,
                 maxFileSize=500 * 1024 * 1024, encoding='utf-8'):
        """
        Args:
            filename: 日志文件名
            when: 时间间隔单位
            interval: 间隔数值
            backupCount: 最大保留文件数
            maxFileSize: 单个文件最大大小（字节）
            encoding: 文件编码
        """
        self.maxFileSize = maxFileSize
        self.file_counter = 0
        self.current_file_size = 0

        # 确保目录存在
        os.makedirs(os.path.dirname(filename), exist_ok=True)

        super().__init__(
            filename=filename,
            when=when,
            interval=interval,
            backupCount=backupCount,
            encoding=encoding
        )

    def shouldRollover(self, record):
        """检查是否需要滚动（基于大小和时间）"""
        if self.stream is None:
            self.stream = self._open()

        # 检查文件大小
        if self.current_file_size >= self.maxFileSize:
            return 1

        # 检查时间间隔
        return super().shouldRollover(record)

    def doRollover(self):
        """执行滚动操作"""
        super().doRollover()
        self.current_file_size = 0
        self.file_counter += 1


class LevelThresholdFilter(logging.Filter):
    """模拟logback的ThresholdFilter"""

    def __init__(self, level):
        super().__init__()
        self.level = logging.getLevelName(level.upper())

    def filter(self, record):
        return record.levelno >= self.level


class ColorFormatter(logging.Formatter):
    """自定义彩色日志格式化器（控制台输出使用）"""

    COLORS = {
        'DEBUG': Fore.WHITE,
        'INFO': Fore.WHITE,
        'WARNING': Fore.YELLOW,
        'ERROR': Fore.RED,
        'CRITICAL': Fore.MAGENTA + Style.BRIGHT
    }

    def format(self, record):
        level_color = self.COLORS.get(record.levelname, Fore.WHITE)

        # 格式化日志记录
        formatter = logging.Formatter(
            fmt=LOG_PATTERN,
            datefmt=DATE_FORMAT
        )
        message = formatter.format(record)

        return f"{level_color}{message}{Style.RESET_ALL}"


class StandardFormatter(logging.Formatter):
    """标准日志格式化器（文件输出使用）"""

    def __init__(self):
        super().__init__(
            fmt=LOG_PATTERN,
            datefmt=DATE_FORMAT
        )


def setup_logger():
    """配置日志系统（与logback配置对应）"""
    logger = logging.getLogger()
    logger.setLevel(logging.DEBUG)

    # 清除所有现有处理器
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)

    # 1. 控制台输出（对应logback中的STDOUT）
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logger.level)
    console_formatter = ColorFormatter()
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    # 标准格式化器（用于文件输出）
    file_formatter = StandardFormatter()

    # 2. DEBUG级别文件输出（对应logback中的DEBUG_FILE）
    debug_handler = SizeAndTimeBasedRotatingFileHandler(
        filename=os.path.join(LOG_PATH, "debug.log"),
        when='midnight',
        interval=1,
        backupCount=30,
        maxFileSize=500 * 1024 * 1024,  # 500MB
        encoding='utf-8'
    )
    debug_handler.setLevel(logging.DEBUG)
    debug_handler.setFormatter(file_formatter)
    # 添加阈值过滤器（只记录DEBUG及以上级别）
    debug_handler.addFilter(LevelThresholdFilter('DEBUG'))
    logger.addHandler(debug_handler)

    # 3. INFO级别文件输出（对应logback中的INFO_FILE）
    info_handler = SizeAndTimeBasedRotatingFileHandler(
        filename=os.path.join(LOG_PATH, "info.log"),
        when='midnight',
        interval=1,
        backupCount=30,
        maxFileSize=500 * 1024 * 1024,  # 500MB
        encoding='utf-8'
    )
    info_handler.setLevel(logging.INFO)
    info_handler.setFormatter(file_formatter)
    # 添加阈值过滤器（只记录INFO及以上级别）
    info_handler.addFilter(LevelThresholdFilter('INFO'))
    logger.addHandler(info_handler)

    # 4. ERROR级别文件输出（对应logback中的ERROR_FILE）
    warning_handler = SizeAndTimeBasedRotatingFileHandler(
        filename=os.path.join(LOG_PATH, "warning.log"),
        when='midnight',
        interval=1,
        backupCount=30,
        maxFileSize=500 * 1024 * 1024,  # 500MB
        encoding='utf-8'
    )
    warning_handler.setLevel(logging.WARNING)
    warning_handler.setFormatter(file_formatter)
    # 添加阈值过滤器（只记录ERROR及以上级别）
    warning_handler.addFilter(LevelThresholdFilter('WARNING'))
    logger.addHandler(warning_handler)

    # 5. ERROR级别文件输出（对应logback中的ERROR_FILE）
    error_handler = SizeAndTimeBasedRotatingFileHandler(
        filename=os.path.join(LOG_PATH, "error.log"),
        when='midnight',
        interval=1,
        backupCount=30,
        maxFileSize=500 * 1024 * 1024,  # 500MB
        encoding='utf-8'
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(file_formatter)
    # 添加阈值过滤器（只记录ERROR及以上级别）
    error_handler.addFilter(LevelThresholdFilter('ERROR'))
    logger.addHandler(error_handler)

    return logger

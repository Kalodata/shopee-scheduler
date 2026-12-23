import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from unittest.mock import patch

from loguru import logger

from logs.trace import clear_sink, set_sink, trace


class TraceConcurrencyTests(unittest.TestCase):
    def tearDown(self):
        clear_sink()

    def test_parallel_tasks_do_not_share_sinks(self):
        barrier = threading.Barrier(2)
        logs = [[], []]

        def task(index):
            set_sink(logs[index].append)
            try:
                barrier.wait(timeout=3)
                trace(f"raw-{index}")
                logger.info("formatted-{}", index)
            finally:
                clear_sink()

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(task, index) for index in range(2)]
            for future in futures:
                future.result(timeout=5)
        for index, messages in enumerate(logs):
            self.assertIn(f"raw-{index}", messages)
            self.assertTrue(any(f"formatted-{index}" in message for message in messages))
            self.assertFalse(any(f"raw-{1 - index}" in message or f"formatted-{1 - index}" in message
                                 for message in messages))

    def test_copied_context_reaches_child_without_leaking_to_next_job(self):
        logs = []
        set_sink(logs.append)
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(copy_context().run, trace, "child").result(timeout=3)
            executor.submit(trace, "unowned").result(timeout=3)
        self.assertEqual(logs, ["child"])

    def test_loguru_forwarder_installed_once_when_threads_start_together(self):
        barrier = threading.Barrier(4)

        def install():
            barrier.wait(timeout=3)
            set_sink(lambda line: None)
            clear_sink()

        with patch("logs.trace._sink_installed", False), patch("logs.trace.logger.add") as add, \
                ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(install) for _ in range(4)]
            for future in futures:
                future.result(timeout=5)
            add.assert_called_once()


if __name__ == "__main__":
    unittest.main()

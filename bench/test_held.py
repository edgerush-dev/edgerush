"""held.py weighs held HTTP/3 connections only once every one of them has been answered."""

import unittest

import held

LOAD = """finished in 46.27s, 865.51 req/s, 131.30KB/s
requests: 38948 total, 40809 started, 38948 done, 38948 succeeded, {failed} failed, 0 errored, 0 timeout
status codes: 38948 2xx, 0 3xx, 0 4xx, 0 5xx
                     min         max         mean         sd        +/- sd
time for request:      302us      15.26s       1.43s       3.06s    92.63%
time for connect:      1.23s      17.81s       5.40s       3.31s    65.86%
time to 1st byte:      3.42s      {last}       8.40s       4.32s    68.14%
req/s           :       0.00        0.11        0.09        0.03    89.35%
"""

# A proxy's resident KiB every 5 s, as the 10,000-connection run in #679 saw it: rising
# until the last connection had been answered, at 20.57 s, then level.
SAMPLES = [(5.0, 225944), (10.0, 385464), (15.0, 434692), (20.0, 437772),
           (25.0, 449172), (30.0, 441748), (35.0, 449376), (40.0, 441696)]


def load(last="20.57s", failed=0):
    return LOAD.format(last=last, failed=failed)


class Read(unittest.TestCase):
    def test_the_last_first_answer_is_read_in_seconds_whatever_its_unit(self):
        self.assertEqual(held.last_first_answer(load("20.57s")), 20.57)
        self.assertEqual(held.last_first_answer(load("487.69ms")), 0.48769)
        self.assertEqual(held.last_first_answer(load("302us")), 0.000302)

    def test_output_without_a_summary_has_no_last_first_answer(self):
        self.assertIsNone(held.last_first_answer("Stopped all clients for thread #0\n"))

    def test_requests_are_read_as_answered_and_failed(self):
        self.assertEqual(held.requests(load(failed=7)), (38948, 7))
        self.assertIsNone(held.requests("no summary\n"))


class Weigh(unittest.TestCase):
    def test_only_samples_after_the_last_first_answer_are_weighed(self):
        # The median of 25-40 s; the samples at 5-20 s, before every connection had been
        # answered, are not part of it.
        self.assertEqual(held.weigh(SAMPLES, 20.57), (449172 + 441748) // 2)

    def test_too_few_samples_after_the_last_first_answer_weigh_nothing(self):
        self.assertIsNone(held.weigh(SAMPLES, 30.1))
        self.assertEqual(held.weigh(SAMPLES, 29.9), 441748)


class Out(unittest.TestCase):
    def lines(self, text, samples=SAMPLES):
        return dict(line.split(maxsplit=1)
                    for line in held.out(text, samples, quiet=21312, count=10000))

    def test_a_settled_run_gives_what_each_connection_holds(self):
        read = self.lines(load())
        self.assertEqual(read["answered"], "38948")
        self.assertEqual(read["last_first_answer_s"], "20.57")
        self.assertEqual(read["rss_quiet_kb"], "21312")
        self.assertEqual(read["rss_held_kb"], "445460")
        self.assertEqual(read["per_connection_bytes"], str((445460 - 21312) * 1024 // 10000))
        self.assertNotIn("unsettled", read)

    def test_a_run_answered_too_late_is_unsettled_rather_than_low(self):
        # As held_h3 weighed before #679: one sample, at 11 s, with connections still
        # coming up.
        read = self.lines(load(), samples=[(11.0, 385464)])
        self.assertNotIn("per_connection_bytes", read)
        self.assertIn("20.57", read["unsettled"])

    def test_failed_requests_leave_it_unsettled(self):
        read = self.lines(load(failed=3))
        self.assertNotIn("per_connection_bytes", read)
        self.assertIn("3 requests failed", read["unsettled"])

    def test_output_without_a_summary_is_unsettled(self):
        read = self.lines("Stopped all clients for thread #0\n")
        self.assertNotIn("per_connection_bytes", read)
        self.assertIn("unsettled", read)


if __name__ == "__main__":
    unittest.main()

import random
import unittest

import beacon_hunter as b


def rows(gaps, dst="203.0.113.9", size=lambda: 300):
    t, out = 0, []
    for g in gaps:
        t += g
        out.append((t, "10.0.0.5", dst, "443", size()))
    return out


class Tests(unittest.TestCase):
    def setUp(self):
        random.seed(1)

    def test_beacon_with_jitter(self):
        hit = b.hunt(rows([60 + random.uniform(-6, 6) for _ in range(40)]))[0]
        self.assertGreaterEqual(hit["score"], 90)
        self.assertAlmostEqual(hit["interval"], 60, delta=3)

    def test_human_browsing_scores_low(self):
        traffic = rows([random.expovariate(1 / 90) for _ in range(60)], size=lambda: random.randint(100, 9000))
        self.assertLess(b.hunt(traffic)[0]["score"], 80)

    def test_missed_beacons_still_found(self):
        self.assertGreaterEqual(b.hunt(rows([60] * 20 + [3600] + [60] * 20))[0]["score"], 95)

    def test_filters(self):
        self.assertEqual(b.hunt(rows([60] * 5)), [])
        self.assertEqual(b.hunt(rows([60] * 30, dst="10.0.0.9")), [])
        self.assertEqual(b.hunt(rows([60] * 30), allow=["203.0.113.9"]), [])
        self.assertEqual(b.hunt(rows([1] * 30)), [])


if __name__ == "__main__":
    unittest.main()

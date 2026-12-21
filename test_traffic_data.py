import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
from sklearn.preprocessing import StandardScaler

import traffic_data as traffic


class TrafficDataTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "traffic.csv"

    def test_external_path_and_batched_scaling_preserve_large_values(self):
        rows = []
        for i in range(3):
            row = dict.fromkeys(traffic.COLUMNS, 0)
            row.update(duration=i * 50000, num_root=i * 300, src_bytes=i * 3000000000,
                       protocol_type="tcp", service="http", flag="SF",
                       label="normal." if i else "attack.")
            rows.append(",".join(map(str, row.values())))
        self.path.write_text("\n".join(rows))
        with patch.dict(os.environ, AEGIS_DATASET_PATH=str(self.path)), patch.object(traffic, "BATCH_ROWS", 2):
            scaled, raw, labels, encoders, _ = traffic.load_dataset()
        self.assertEqual(raw.duration.max(), 100000)
        self.assertEqual(raw.num_root.max(), 600)
        self.assertEqual(raw.src_bytes.max(), 6000000000)
        self.assertEqual(list(labels.classes_), ["attack.", "normal."])
        self.assertEqual(encoders["service"].inverse_transform([0])[0], "http")
        np.testing.assert_array_equal(scaled.label, raw.label)
        np.testing.assert_allclose(scaled.iloc[:, :-1], StandardScaler().fit_transform(raw.iloc[:, :-1]), atol=1e-6)

    def test_lfs_pointer_explains_how_to_select_local_data(self):
        self.path.write_text("version https://git-lfs.github.com/spec/v1\n")
        with self.assertRaisesRegex(ValueError, "AEGIS_DATASET_PATH"):
            traffic.load_dataset(self.path)

    def test_incomplete_records_are_rejected(self):
        self.path.write_text("1,tcp,http,SF\n")
        with self.assertRaises(ValueError):
            traffic.load_dataset(self.path)

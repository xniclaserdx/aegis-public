"""Shared KDD feature order, category encoding and scaling for training and inference."""

import os
from pathlib import Path

import numpy as np
import pandas as pd
from dotenv import load_dotenv
from sklearn.preprocessing import LabelEncoder, StandardScaler

load_dotenv()

DEFAULT_CSV = Path(__file__).with_name("kddcup_data_corrected.csv")
BATCH_ROWS = 65536
CATEGORICAL = ("protocol_type", "service", "flag", "label")
COLUMNS = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'land',
    'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root',
    'num_file_creations', 'num_shells', 'num_access_files', 'num_outbound_cmds',
    'is_host_login', 'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate',
    'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
    'dst_host_srv_rerror_rate', 'label'
]


def read_encoded(data_path=None):
    """Read the fixed feature schema and encode the shared categorical vocabulary."""
    path = Path(data_path or os.getenv("AEGIS_DATASET_PATH") or DEFAULT_CSV).expanduser()
    with path.open("rb") as source:
        if source.readline(128).startswith(b"version https://git-lfs.github.com/spec/"):
            raise ValueError("Git LFS pointer found. Set AEGIS_DATASET_PATH to a local CSV or run git lfs pull.")
        source.seek(0)
        # KDD durations and counts can exceed signed 16-bit and 8-bit integers.
        types = {name: "int32" for name in COLUMNS}
        types.update({name: "float64" for name in COLUMNS if name.endswith("_rate")})
        types.update({name: "category" for name in CATEGORICAL})
        types.update(src_bytes="int64", dst_bytes="int64")
        frame = pd.read_csv(source, names=COLUMNS, dtype=types)

    if frame.empty or not isinstance(frame.index, pd.RangeIndex) or frame.isna().any().any():
        raise ValueError("Expected complete KDD records with 41 features and a label.")

    encoders = {}
    for name in CATEGORICAL:
        encoder = LabelEncoder()
        frame[name] = encoder.fit_transform(frame[name]).astype(np.int32)
        encoders[name] = encoder

    return frame, encoders.pop("label"), encoders


def fit_scaler(frame):
    """Fit on the training partition with bounded temporary float64 buffers."""
    scaler = StandardScaler()
    for start in range(0, len(frame), BATCH_ROWS):
        scaler.partial_fit(frame.iloc[start:start + BATCH_ROWS, :-1])
    return scaler


def scale_features(frame, scaler):
    features = np.empty((len(frame), frame.shape[1] - 1), dtype=np.float32)
    for start in range(0, len(frame), BATCH_ROWS):
        features[start:start + BATCH_ROWS] = scaler.transform(frame.iloc[start:start + BATCH_ROWS, :-1])
    standardized = pd.DataFrame(features, columns=frame.columns[:-1], index=frame.index, copy=False)
    standardized["label"] = frame["label"]
    return standardized


def load_dataset(data_path=None):
    """Return model features and unscaled display values with matching row indices."""
    frame, labels, encoders = read_encoded(data_path)
    scaler = fit_scaler(frame)
    return scale_features(frame, scaler), frame, labels, encoders, scaler

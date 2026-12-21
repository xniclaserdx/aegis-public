import hashlib
import logging
import os
import threading
from collections import deque
from datetime import datetime

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from flask import (Blueprint, Flask, jsonify, render_template_string, request,
                   send_file, url_for)
from flask_socketio import SocketIO, disconnect, join_room
from sklearn.preprocessing import LabelEncoder, StandardScaler
from torch.utils.data import Dataset

from app_start_login_register import get_session_email, get_session_role, role_required

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

dashboard_routes = Blueprint("dashboard_routes",__name__)
socketio = SocketIO()


def simulation_room(session_id: str) -> str:
    """Keep the session cookie out of Socket.IO room names and payloads."""
    return 'simulation:' + hashlib.sha256(session_id.encode()).hexdigest()


def dashboard_session() -> str | None:
    session_id = request.cookies.get('logged_in')
    if session_id and get_session_role(session_id) in ('user', 'admin'):
        return session_id
    return None


# Configuration constants
LAST_ROWS_BUFFER_SIZE = 120  # Number of recent rows to keep in memory for data table display
ATTACK_SAMPLING_PROBABILITY = 0.08  # Probability of sampling attack traffic (8%)
MODEL_HIDDEN_LAYER_SIZE = 128  # Hidden layer size for neural network model

# Enable X-Sendfile to serve static files via the web server (e.g., Nginx)
model_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trained_nn_model.pth")
DATASET_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kddcup_data_corrected.csv")

# Dataset definition needed for the simulation 
class NetDataset(Dataset):
    def __init__(self, data):
        # Preload features and labels as tensors and drop the target column
        self.features = torch.tensor(data.drop('label', axis=1).values, dtype=torch.float32)
        self.labels = torch.tensor(data['label'].values, dtype=torch.long)
    def __len__(self):
        return len(self.features)
    def __getitem__(self, idx):
        return self.features[idx], self.labels[idx] # Return features and labels as tensors

# Simple Neural Network needed for the simulation needed for initialization of the model
class SimpleNN(nn.Module):
    def __init__(self, input_size, hidden_size, output_size):
        super(SimpleNN, self).__init__()
        self.fc1 = nn.Linear(input_size, hidden_size)
        self.fc2 = nn.Linear(hidden_size, hidden_size)
        self.fc3 = nn.Linear(hidden_size, output_size)
        self.relu = nn.ReLU()
        self.softmax = nn.LogSoftmax(dim=1)
    def forward(self, x): # Forward pass of the neural network
        x = self.relu(self.fc1(x))
        x = self.relu(self.fc2(x))
        return self.softmax(self.fc3(x))
    def reset_parameters(self): # Reset the parameters of the neural network
        for layer in self.children():
            if hasattr(layer, 'reset_parameters'):
                layer.reset_parameters()

# Training class needed for the simulation as part of the model initialization
class DataSimulator:
    def __init__(self, model, df, df_copy, label_enc, le_encoders, scaler):
        self.model = model # Neural network model
        self.df = df # Original dataset standardized for model input
        self.df_copy = df_copy # Copy of the original dataset for display purposes
        self.label_enc = label_enc # Label encoder for the target column
        self.le_encoders = le_encoders # Label encoders for the categorical columns
        self.scaler = scaler # Standard scaler for the dataset
        self.last_120_rows = deque(maxlen=LAST_ROWS_BUFFER_SIZE)  # Using deque for FIFO efficiency
        self.normal_count = 0 # Counter for normal traffic
        self.bad_count = 0 # Counter for bad traffic (attacks)
        self.label_mapping = {i: label for i, label in enumerate(label_enc.classes_)}  # Initialize once
        self.df_normal = df[df['label'] == label_enc.transform(['normal.'])[0]]  # Filter normal traffic data
        self.df_attack = df[df['label'] != label_enc.transform(['normal.'])[0]]  # Filter attack traffic data
        self.uuid = None  # Server-side session identifier assigned by initialize_simulation.

    def simulate_incoming_data(self, stop_event: threading.Event) -> None:
        while not stop_event.is_set():
            try:
                if get_session_role(self.uuid) not in ('user', 'admin'):
                    prune_simulations()
                    return
                current_time = datetime.now().strftime('%H:%M:%S')
                row, original_row = self.get_random_row()
                update_data = self.prepare_update_data(current_time, original_row)
                predicted_label_str = self.predict_label(row)
                if get_session_role(self.uuid) not in ('user', 'admin'):
                    prune_simulations()
                    return
                self.update_counters(predicted_label_str)
                bad_traffic_percentage = self.calculate_bad_traffic_percentage()
                self.update_data(update_data, predicted_label_str, bad_traffic_percentage)
                socketio.emit('update_data', update_data, to=simulation_room(self.uuid))
                self.update_last_120_rows(current_time, original_row, predicted_label_str)
                stop_event.wait(1)
            except Exception:
                logger.exception("Dashboard simulation stopped unexpectedly")
                socketio.emit('simulation_status', {
                    'status': 'error', 'message': 'Simulation interrupted. Try starting it again.'
                }, to=simulation_room(self.uuid))
                return

    def get_random_row(self):
        """Get a random row from the dataset with 8% probability of attack traffic."""
        if np.random.rand() < ATTACK_SAMPLING_PROBABILITY:
            row = self.df_attack.sample(n=1).iloc[0]
        else:
            row = self.df_normal.sample(n=1).iloc[0]
        original_row = self.df_copy.loc[row.name]
        return row, original_row

    def update_counters(self, predicted_label_str):
        if predicted_label_str == 'normal.':
            self.normal_count += 1
        else:
            self.bad_count += 1

    def calculate_bad_traffic_percentage(self):
        total_count = self.normal_count + self.bad_count
        return (self.bad_count / total_count) * 100 if total_count > 0 else 0

    def update_data(self, update_data, predicted_label_str, bad_traffic_percentage):
        update_data.update({
            'predicted_label': predicted_label_str,
            'normal_count': self.normal_count,
            'bad_count': self.bad_count,
            'bad_traffic_percentage': bad_traffic_percentage,
        })

    def predict_label(self, row: pd.Series) -> str:
        try:
            input_data = torch.tensor(row.values[:-1], dtype=torch.float32).unsqueeze(0) # Prepare the input data for the model
            with torch.no_grad(): # Disable gradient calculation for inference
                prediction = self.model(input_data) # Get the prediction from the model
                predicted_label = prediction.argmax(dim=1).item() # Get the predicted label
            return self.label_mapping.get(predicted_label, "Unknown") # Return the predicted label as a string
        except Exception:
            return "Unknown"

    def update_last_120_rows(self, current_time: str, original_row: pd.Series, predicted_label_str: str) -> None:
        try:
            new_row = original_row.copy() # Copy the original row for display purposes
            new_row['timestamp'] = current_time # Update the timestamp in the new row
            new_row['predicted_label'] = predicted_label_str # Update the predicted label in the new row
            new_row['label'] = self.label_enc.inverse_transform([int(original_row['label'])])[0] # Update the real label in the new row
            self.last_120_rows.append(new_row) # Append the new row to the last 120 rows
        except Exception as e:
            logger.error(f"Error updating last 120 rows: {str(e)}")
            return None

    def prepare_update_data(self, current_time: str, original_row: pd.Series) -> dict:
        """Build the public traffic fields sent to a session's dashboard."""
        return {
            'timestamp': current_time, 
            'duration': int(original_row['duration']),
            'protocol_type': self.le_encoders['protocol_type'].inverse_transform([int(original_row['protocol_type'])])[0],
            'service': self.le_encoders['service'].inverse_transform([int(original_row['service'])])[0],
            'flag': self.le_encoders['flag'].inverse_transform([int(original_row['flag'])])[0],
            'src_bytes': int(original_row['src_bytes']),
            'dst_bytes': int(original_row['dst_bytes']),
            'logged_in': int(original_row['logged_in']),
            'count': int(original_row['count']),
            'srv_count': int(original_row['srv_count']),
            'same_srv_rate': float(original_row['same_srv_rate']),
            'diff_srv_rate': float(original_row['diff_srv_rate']),
            'srv_diff_host_rate': float(original_row['srv_diff_host_rate']),
            'dst_host_count': int(original_row['dst_host_count']),
            'dst_host_srv_count': int(original_row['dst_host_srv_count']),
            'predicted_label': None,
            'real_label': self.label_enc.inverse_transform([int(original_row['label'])])[0],
            'normal_count': self.normal_count,
            'bad_count': self.bad_count,
            'bad_traffic_percentage': 0,
        }

# Column definitions for dataset
cols = [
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

DATASET_DTYPES = {
    'duration': 'int16', 'protocol_type': 'category', 'service': 'category',
    'flag': 'category', 'src_bytes': 'int32', 'dst_bytes': 'int32',
    'land': 'int8', 'wrong_fragment': 'int8', 'urgent': 'int8',
    'hot': 'int8', 'num_failed_logins': 'int8', 'logged_in': 'int8',
    'num_compromised': 'int8', 'root_shell': 'int8', 'su_attempted': 'int8',
    'num_root': 'int8', 'num_file_creations': 'int8', 'num_shells': 'int8',
    'num_access_files': 'int8', 'num_outbound_cmds': 'int8', 'is_host_login': 'int8',
    'is_guest_login': 'int8', 'count': 'int16', 'srv_count': 'int16',
    'serror_rate': 'float64', 'srv_serror_rate': 'float64',
    'rerror_rate': 'float64', 'srv_rerror_rate': 'float64',
    'same_srv_rate': 'float64', 'diff_srv_rate': 'float64',
    'srv_diff_host_rate': 'float64', 'dst_host_count': 'int16',
    'dst_host_srv_count': 'int16', 'dst_host_same_srv_rate': 'float64',
    'dst_host_diff_srv_rate': 'float64', 'dst_host_same_src_port_rate': 'float64',
    'dst_host_srv_diff_host_rate': 'float64', 'dst_host_serror_rate': 'float64',
    'dst_host_srv_serror_rate': 'float64', 'dst_host_rerror_rate': 'float64',
    'dst_host_srv_rerror_rate': 'float64', 'label': 'category'
}

simulation_resources = None

def load_dataset(data_path: str = DATASET_PATH):
    """Load and preprocess the simulation dataset when the dashboard needs it."""
    try:
        loaded_df = pd.read_csv(
            data_path,
            names=cols,
            dtype=DATASET_DTYPES,
            engine='c',
            low_memory=True
        )
        loaded_le_encoders = {col: LabelEncoder() for col in ['protocol_type', 'service', 'flag']}
        for col, le in loaded_le_encoders.items():
            loaded_df[col] = le.fit_transform(loaded_df[col]).astype('int8')

        loaded_label_enc = LabelEncoder()
        loaded_df['label'] = loaded_label_enc.fit_transform(loaded_df['label']).astype('int8')
        loaded_df_copy = loaded_df.copy(deep=False)

        loaded_scaler = StandardScaler()
        loaded_df[loaded_df.columns[:-1]] = loaded_scaler.fit_transform(loaded_df[loaded_df.columns[:-1]])
        return loaded_df, loaded_df_copy, loaded_label_enc, loaded_le_encoders, loaded_scaler
    except Exception as e:
        raise RuntimeError(
            "Unable to load kddcup_data_corrected.csv. Run `git lfs pull` to fetch the dataset."
        ) from e

def load_model_for_dataset(loaded_df, loaded_label_enc, model_path: str = model_file_path):
    """Load the pre-trained model for the already prepared dataset."""
    try:
        loaded_model = SimpleNN(
            input_size=loaded_df.shape[1] - 1,
            hidden_size=MODEL_HIDDEN_LAYER_SIZE,
            output_size=len(loaded_label_enc.classes_)
        )
        checkpoint = torch.load(model_path, map_location=torch.device('cpu'))
        loaded_model.load_state_dict(checkpoint['model_state_dict'])
        loaded_model.eval()
        return loaded_model
    except Exception as e:
        raise RuntimeError("Unable to load trained_nn_model.pth.") from e

def load_simulation_resources():
    """Load dashboard data and model once, on demand."""
    global simulation_resources
    if simulation_resources is None:
        loaded_df, loaded_df_copy, loaded_label_enc, loaded_le_encoders, loaded_scaler = load_dataset()
        loaded_model = load_model_for_dataset(loaded_df, loaded_label_enc)
        simulation_resources = (
            loaded_model,
            loaded_df,
            loaded_df_copy,
            loaded_label_enc,
            loaded_le_encoders,
            loaded_scaler
        )
    return simulation_resources

# Keep one worker per authenticated session across refreshes and multiple tabs.
simulations = []
_registry_lock = threading.Lock()
_initialization_lock = threading.Lock()


def map_uuid_to_simulation(uuid: str) -> dict | None:
    with _registry_lock:
        return next((sim for token, sim in simulations if token == uuid), None)


def prune_simulations():
    """Release inactive histories after a session expires or is revoked."""
    with _registry_lock:
        simulations[:] = [(token, sim) for token, sim in simulations
                          if get_session_role(token) in ('user', 'admin')]


def initialize_simulation(user_uuid: str) -> dict:
    """Serialize cold starts without blocking reads of the existing registry."""
    with _initialization_lock:
        simulation = map_uuid_to_simulation(user_uuid)
        if simulation is None:
            simulator = DataSimulator(*load_simulation_resources())
            simulator.uuid = user_uuid
            simulation = {
                'status': threading.Event(),
                'data_simulator': simulator,
                'thread': None,
                'control_lock': threading.Lock(),
            }
            with _registry_lock:
                simulations.append((user_uuid, simulation))
        return simulation


def get_dashboard_template() -> str:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates/dashboard.html')) as f:
        return f.read()

def decode_categorical_columns(df, le_encoders):
    for col, encoder in le_encoders.items():
        if col in df.columns:
            label_mapping = {i: label for i, label in enumerate(encoder.classes_)}
            df[col] = df[col].map(label_mapping)
    return df

def reorder_columns(df):
    cols = list(df.columns)
    if 'timestamp' in cols:
        cols.insert(0, cols.pop(cols.index('timestamp')))
    return df[cols]

def render_template_with_table(table_html, df_last_120):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates/datatable.html")) as f:
        template = f.read()
    return render_template_string(template, table_html=table_html, df_last_120=df_last_120)

def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""
    try:
        sha256_hash = hashlib.sha256() 
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        logger.error(f"Error during SHA-256 calculation: {str(e)}")
        return "Error during SHA-256 calculation. Please check the file path."

def get_user_info(user_data_from_session: str) -> dict:
    """Retrieve user information from session data."""
    return {
        'email': get_session_email(user_data_from_session),
        'role': get_session_role(user_data_from_session)
    }

def start_user_simulation(simulation: dict) -> bool:
    if not simulation:
        return False
    with simulation['control_lock']:
        worker = simulation['thread']
        if worker is not None and worker.is_alive():
            return False
        simulator = simulation['data_simulator']
        simulation['status'].clear()
        worker = threading.Thread(
            target=simulator.simulate_incoming_data,
            args=(simulation['status'],),
            daemon=True,
        )
        simulation['thread'] = worker
        # The first update (or a worker error) must follow the started event.
        socketio.emit('simulation_status', {'status': 'started'}, to=simulation_room(simulator.uuid))
        worker.start()
        return True


def _stop_worker(simulation: dict) -> bool:
    """Called under the control lock so reset cannot race with a new start."""
    worker = simulation['thread']
    if worker is None or not worker.is_alive():
        return False
    simulation['status'].set()
    worker.join()
    simulation['thread'] = None
    return True


def stop_user_simulation(simulation: dict) -> bool:
    if not simulation:
        return False
    with simulation['control_lock']:
        if not _stop_worker(simulation):
            return False
        socketio.emit('simulation_status', {'status': 'stopped'},
                      to=simulation_room(simulation['data_simulator'].uuid))
        return True


def reset_user_data(simulation: dict) -> None:
    if not simulation:
        return
    with simulation['control_lock']:
        _stop_worker(simulation)
        simulator = simulation['data_simulator']
        simulator.normal_count = 0
        simulator.bad_count = 0
        simulator.last_120_rows.clear()
        socketio.emit('simulation_status', {'status': 'reset'}, to=simulation_room(simulator.uuid))


@dashboard_routes.route('/user_info')
@role_required('user','admin')
def user_info() -> jsonify:
    """Return user information as JSON."""
    try:
        user_data_from_session = request.cookies.get("logged_in")
        user_data = get_user_info(user_data_from_session)
        return jsonify(user_data)
    except Exception as e:
        logger.error(f"Error during user information retrieval: {str(e)}")
        return "Error during user information retrieval. Please check the user information logic."

def send_current_status(simulation):
    """Sync a new tab or acknowledge a command already applied by another tab."""
    if simulation is None:
        socketio.emit('simulation_status', {'status': 'stopped'}, to=request.sid)
        return
    with simulation['control_lock']:
        worker = simulation['thread']
        simulator = simulation['data_simulator']
        socketio.emit('simulation_status', {
            'status': 'started' if worker and worker.is_alive() else 'stopped',
            'normal_count': simulator.normal_count,
            'bad_count': simulator.bad_count,
        }, to=request.sid)


@socketio.on('connect')
def connect_dashboard(auth=None):
    """Authorize the handshake and synchronize just the connecting tab."""
    session_id = dashboard_session()
    if not session_id:
        return False
    prune_simulations()
    join_room(simulation_room(session_id))
    send_current_status(map_uuid_to_simulation(session_id))


@socketio.on('start_simulation')
def start_simulation() -> None:
    """Start the network traffic simulation for the current user."""
    try:
        session_id = dashboard_session()
        if not session_id:
            return disconnect()
        simulation = map_uuid_to_simulation(session_id)
        start_user_simulation(simulation)
    except Exception as e:
        logger.error(f"Error during simulation start: {str(e)}")
        return "Error during simulation start. Please check the simulation logic."

@socketio.on('stop_simulation')
def stop_simulation() -> None:
    """Stop the network traffic simulation for the current user."""
    try:
        session_id = dashboard_session()
        if not session_id:
            return disconnect()
        simulation = map_uuid_to_simulation(session_id)
        stop_user_simulation(simulation)
    except Exception as e:
        logger.error(f"Error during simulation stop: {str(e)}")
        return "Error during simulation stop. Please check the simulation logic."


@socketio.on('reset_data')
def reset_data() -> None:
    """Reset simulation data for the current user."""
    try:
        session_id = dashboard_session()
        if not session_id:
            return disconnect()
        simulation = map_uuid_to_simulation(session_id)
        reset_user_data(simulation)
    except Exception as e:
        logger.error(f"Error during data reset: {str(e)}")
        return "Error during data reset. Please check the data reset logic."


@dashboard_routes.route('/received_data')
@role_required('user','admin')
def open_datatable():
    """Display the data table view with last 120 network traffic rows."""
    try:
        simulation = map_uuid_to_simulation(request.cookies.get('logged_in'))
        if simulation:
            data_simulator = simulation['data_simulator']
            last_120_rows = list(data_simulator.last_120_rows)
            if not last_120_rows:
                return "No data available. Start simulation first.", 500
            df_last_120 = pd.DataFrame(last_120_rows)
            df_last_120 = decode_categorical_columns(df_last_120, data_simulator.le_encoders)
            df_last_120 = reorder_columns(df_last_120)
            table_html = df_last_120.to_html(classes="table table-striped table-bordered", index=False)
            return render_template_with_table(table_html, df_last_120)
    except Exception as e:
        logger.error(f"Error during data retrieval: {str(e)}")
        return "Error during data retrieval. Please check the data retrieval logic."


@dashboard_routes.route('/model_evaluation')
@role_required('user','admin')
def model_evaluation():
    """Display model evaluation information and architecture."""
    try:
        try:
            sha256_hash_calc = calculate_sha256(model_file_path) # Calculate the SHA-256 hash of the model file
        except Exception as e:
            logger.error(f"Error during hash calculation: {str(e)}")
            return "Error during calculating hash."
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates/modelinfo.html")) as f: # Open the model evaluation template
            template = f.read()
        return render_template_string(template, sha256_hash = sha256_hash_calc) # Return the model evaluation template with the SHA-256 hash
    except Exception as e:
        logger.error(f"Error during model evaluation: {str(e)}")
        return "Error during model evaluation. Please check the model evaluation logic."
    
@dashboard_routes.route('/download_model')
@role_required('user','admin')
def download_model():
    """Download the model file."""
    try:
        if os.path.exists(model_file_path):
            return send_file(model_file_path, as_attachment=True, download_name=os.path.basename(model_file_path)) # Send the model file as an attachment
        else:
            return "File not found", 500
    except Exception as e:
        logger.error(f"Error during model download: {str(e)}")
        return "Error during model download. Please check the model download logic."
    
@dashboard_routes.route('/dashboard')
@role_required('user','admin')
def dashboard() -> str:
    """Display the main dashboard view."""
    try:
        user_uuid = request.cookies.get('logged_in')
        simulation = map_uuid_to_simulation(user_uuid)
        if simulation:
            return render_template_string(get_dashboard_template())
        else:
            initialize_simulation(user_uuid)
            return render_template_string(get_dashboard_template())
    except Exception as e:
        logger.error(f"Error during dashboard initialization: {str(e)}")
        return "Error during dashboard initialization. Please check the dashboard template."

if __name__ == '__main__': # Run the application if the script is executed directly (not imported)
    app = Flask(__name__)
    app.register_blueprint(dashboard_routes)
    socketio.init_app(app)
    socketio.run(app, host='0.0.0.0', port=5000)
